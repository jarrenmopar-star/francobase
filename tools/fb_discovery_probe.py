"""Classification helpers for FrancoBase discovery-route probe results."""


def classify(results: dict) -> dict:
    """Classify discovery-route probe responses by HTTP status.

    Expected status values are HTTP status codes, with 0 indicating an
    unreachable route.
    """
    healthy = sorted(route for route, status in results.items() if status == 200)
    drift = sorted(route for route, status in results.items() if status == 404)
    broken = sorted(
        route for route, status in results.items() if status != 200 and status != 404
    )
    return {
        "ok": all(status == 200 for status in results.values()),
        "healthy": healthy,
        "drift": drift,
        "broken": broken,
    }


def verdict(results: dict) -> str:
    """Return the overall health verdict for discovery-route probe results."""
    report = classify(results)
    if report["ok"]:
        return "HEALTHY"
    if report["drift"] and not report["broken"]:
        return "DRIFT"
    return "BROKEN"
