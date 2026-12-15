// pgoutput binary protocol parser (PostgreSQL logical replication,
// proto_version=1). Streaming: feed() accepts arbitrary chunks and
// returns complete change events. Used by modules/realtime/run.ts.

export type Relation = { id: number; namespace: string; table: string; cols: string[] };
export type Change = {
  table: string;
  event: "INSERT" | "UPDATE" | "DELETE";
  pk: string;
  pkValue: string | null;
  row: Record<string, string | null> | null;
  oldRow: Record<string, string | null> | null;
};

export class PgOutputParser {
  buf = new Uint8Array(0);
  relations = new Map<number, Relation>();
  tables: Record<string, string>;

  constructor(tables: Record<string, string>) {
    this.tables = tables;
  }

  feed(chunk: Uint8Array): Change[] {
    const merged = new Uint8Array(this.buf.length + chunk.length);
    merged.set(this.buf);
    merged.set(chunk, this.buf.length);
    this.buf = merged;
    const out: Change[] = [];
    while (true) {
      const parsed = this.tryParse();
      if (!parsed) break;
      if (parsed.change) out.push(parsed.change);
    }
    return out;
  }

  private tryParse(): { consumed: number; change: Change | null } | null {
    // pg_recvlogical separates messages with a 0x0A newline byte (one
    // after each message — the first message has no leading newline).
    // Skip separator bytes at message boundaries. (Embedded 0x0A bytes
    // inside a message are never mistaken for a boundary: the parser
    // reads exact lengths within a message.)
    while (this.buf.length > 0 && this.buf[0] === 0x0a) this.buf = this.buf.slice(1);
    if (this.buf.length < 1) return null;
    const b = this.buf;
    if (b.length < 1) return null;
    const type = String.fromCharCode(b[0]);
    let off = 1;
    const need = (n: number) => b.length >= off + n;
    const u16 = () => { const v = (b[off] << 8) | b[off + 1]; off += 2; return v; };
    const u32 = () => {
      const v = b[off] * 2 ** 24 + b[off + 1] * 2 ** 16 + b[off + 2] * 2 ** 8 + b[off + 3];
      off += 4;
      return v;
    };
    const i64 = () => { off += 8; return 0; };
    const cstr = (): string | null => {
      const end = b.indexOf(0, off);
      if (end === -1) return null;
      const s = new TextDecoder().decode(b.slice(off, end));
      off = end + 1;
      return s;
    };
    const tuple = (): Record<string, string | null> | null => {
      if (!need(2)) return null;
      const ncols = u16();
      const rel = this.currentRel;
      const row: Record<string, string | null> = {};
      for (let i = 0; i < ncols; i++) {
        if (!need(1)) return null;
        const kind = String.fromCharCode(b[off]);
        off += 1;
        if (kind === "n") row[rel?.cols[i] ?? `col${i}`] = null;
        else if (kind === "u") row[rel?.cols[i] ?? `col${i}`] = null; // unchanged TOAST
        else if (kind === "t") {
          if (!need(4)) return null;
          const len = u32();
          if (!need(len)) return null;
          row[rel?.cols[i] ?? `col${i}`] = new TextDecoder().decode(b.slice(off, off + len));
          off += len;
        } else throw new Error(`pgoutput: unknown tuple kind 0x${b[off - 1].toString(16)}`); // real protocol error — restart the stream
      }
      return row;
    };

    const start = 0;
    let change: Change | null = null;
    switch (type) {
      case "B": { // Begin: int64 lsn, int64 ts, int32 xid
        if (!need(20)) return null;
        i64(); i64(); off += 4;
        break;
      }
      case "C": { // Commit: int8 flags, int64 lsn, int64 end_lsn, int64 ts
        if (!need(25)) return null;
        off += 25;
        break;
      }
      case "R": { // Relation: int32 id, cstr ns, cstr table, int8 replident, int16 ncols, cols...
        if (!need(4)) return null;
        const id = u32();
        const ns = cstr();
        if (ns === null) return null;
        const table = cstr();
        if (table === null) return null;
        if (!need(1)) return null;
        off += 1; // replica identity
        if (!need(2)) return null;
        const ncols = u16();
        const cols: string[] = [];
        for (let i = 0; i < ncols; i++) {
          if (!need(1)) return null;
          off += 1; // flags
          const name = cstr();
          if (name === null) return null;
          cols.push(name);
          if (!need(8)) return null;
          off += 8; // type oid + modifier
        }
        this.relations.set(id, { id, namespace: ns, table, cols });
        break;
      }
      case "I": { // Insert: int32 relid, 'N', tuple
        if (!need(4)) return null;
        const relId = u32();
        const rel = this.relations.get(relId);
        // Relation messages always precede data in the same stream; an
        // unknown relid means the stream desynced — throw so the stream
        // restarts and re-reads from the slot's restart LSN.
        if (!rel) throw new Error(`pgoutput: unknown relation ${relId} (stream desynced, restarting)`);
        if (!need(1)) return null;
        if (String.fromCharCode(b[off]) !== "N") return null;
        off += 1;
        this.currentRel = rel;
        const row = tuple();
        this.currentRel = undefined;
        if (row === null) return null;
        change = this.toChange(rel, "INSERT", row, null);
        break;
      }
      case "U": { // Update: int32 relid, ['K'|'O' old tuple], 'N' new tuple
        if (!need(4)) return null;
        const relId = u32();
        const rel = this.relations.get(relId);
        if (!rel) throw new Error(`pgoutput: unknown relation ${relId} (stream desynced, restarting)`);
        if (!need(1)) return null;
        let oldRow: Record<string, string | null> | null = null;
        const sub = String.fromCharCode(b[off]);
        if (sub === "K" || sub === "O") {
          off += 1;
          this.currentRel = rel;
          oldRow = tuple();
          this.currentRel = undefined;
          if (oldRow === null) return null;
          if (!need(1)) return null;
        }
        if (String.fromCharCode(b[off]) !== "N") return null;
        off += 1;
        this.currentRel = rel;
        const row = tuple();
        this.currentRel = undefined;
        if (row === null) return null;
        change = this.toChange(rel, "UPDATE", row, oldRow);
        break;
      }
      case "D": { // Delete: int32 relid, 'K'|'O' old tuple
        if (!need(4)) return null;
        const relId = u32();
        const rel = this.relations.get(relId);
        if (!rel) throw new Error(`pgoutput: unknown relation ${relId} (stream desynced, restarting)`);
        if (!need(1)) return null;
        const sub = String.fromCharCode(b[off]);
        if (sub !== "K" && sub !== "O") return null;
        off += 1;
        this.currentRel = rel;
        const oldRow = tuple();
        this.currentRel = undefined;
        if (oldRow === null) return null;
        change = this.toChange(rel, "DELETE", null, oldRow);
        break;
      }
      case "T": { // Truncate: int32 nrels, int8 opts, int32[] relids
        if (!need(4)) return null;
        const n = u32();
        if (!need(1 + 4 * n)) return null;
        off += 1 + 4 * n;
        break;
      }
      case "O": { // Origin: int64 lsn, cstr name
        if (!need(8)) return null;
        i64();
        if (cstr() === null) return null;
        break;
      }
      case "M": { // Message: int64 lsn, int8 transactional, cstr prefix, int32 len, bytes
        if (!need(9)) return null;
        i64();
        off += 1;
        if (cstr() === null) return null;
        if (!need(4)) return null;
        const len = u32();
        if (!need(len)) return null;
        off += len;
        break;
      }
      default:
        // Unknown message type: cannot resync the stream safely.
        throw new Error(`pgoutput: unknown message type 0x${b[0].toString(16)} at offset ${start}`);
    }
    this.buf = this.buf.slice(off);
    return { consumed: off, change };
  }

  private currentRel?: Relation;

  private toChange(
    rel: Relation,
    event: Change["event"],
    row: Record<string, string | null> | null,
    oldRow: Record<string, string | null> | null,
  ): Change | null {
    if (!(rel.table in this.tables)) return null; // not a subscribed table
    const pk = this.tables[rel.table];
    const src = event === "DELETE" ? oldRow : row;
    const pkValue = src ? src[pk] ?? null : null;
    if (pkValue === null || pkValue === undefined) return null;
    return { table: rel.table, event, pk, pkValue, row, oldRow };
  }
}

