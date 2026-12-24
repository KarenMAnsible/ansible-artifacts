import unittest, pathlib, zipfile, io, sys
from archive_engine import transform, TARGET
ROOT=pathlib.Path(sys.argv.pop(1)) if len(sys.argv)>1 else pathlib.Path(__file__).resolve().parents[1]/'fixtures'
class Tests(unittest.TestCase):
 def test_fixtures(self):
  for p in ROOT.glob('*'):
   if p.suffix not in ('.jar','.war'): continue
   with self.subTest(p=p.name):
    b=p.read_bytes()
    if p.name=='corrupt.jar':
     with self.assertRaises(zipfile.BadZipFile): transform(b,'jar')
     continue
    c,n=transform(b,p.suffix[1:]); self.assertEqual(n,0 if p.name.startswith('clean') else 1)
    self.assertEqual(transform(c,p.suffix[1:]),(c,0))
    if not n: self.assertEqual(b,c)
 def test_signed(self):
  b=io.BytesIO()
  with zipfile.ZipFile(b,'w') as z: z.writestr(TARGET,b'x'); z.writestr('META-INF/X.SF',b'x')
  with self.assertRaises(ValueError): transform(b.getvalue(),'jar')
 def test_duplicate(self):
  b=io.BytesIO()
  with zipfile.ZipFile(b,'w') as z: z.writestr(TARGET,b'x'); z.writestr(TARGET,b'y')
  with self.assertRaises(ValueError): transform(b.getvalue(),'jar')
if __name__=='__main__': unittest.main()
