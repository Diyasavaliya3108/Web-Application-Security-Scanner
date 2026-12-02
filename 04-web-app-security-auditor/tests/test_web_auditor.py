import sys,unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"src"))
from web_auditor import audit
class TestURLValidation(unittest.TestCase):
 def test_rejects_http_without_opt_in(self):
  with self.assertRaises(ValueError): audit("http://127.0.0.1:8000")
if __name__=="__main__":unittest.main()
