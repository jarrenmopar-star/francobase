import sys, unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent.parent/'tools'))
from fb_discovery_probe import classify,verdict
class T(unittest.TestCase):
 def test_healthy(self): self.assertEqual(verdict({'a':200}),'HEALTHY')
 def test_drift_broken(self):
  self.assertEqual(verdict({'a':200,'b':404}),'DRIFT'); self.assertEqual(verdict({'a':0,'b':404}),'BROKEN'); self.assertEqual(classify({'b':404,'a':200})['drift'],['b'])
