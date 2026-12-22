import tempfile, unittest, zipfile, sys
from pathlib import Path
from unittest.mock import patch
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import bridge, excel_tasks as x
M={"sheet":"Imax","header_row":1,"station":1,"imax":2,"rated":3,"owner":4}
class ExcelTests(unittest.TestCase):
    def setUp(self):
        self.t=tempfile.TemporaryDirectory(); self.root=Path(self.t.name)
        for n in ("inbox","output"): (self.root/n).mkdir()
        self.f=self.root/"inbox"/"test.xlsx"
        x.write_xlsx(self.f,[["Tram","Imax","Rated","Owner"],["A",120,250,"DL"],["B",260,250,"KH"],["Bad",3,0,"DL"],["=literal",5,10,"DL"]])
        self.p=patch.object(bridge,"DATA",self.root);self.p.start()
        self.g=bridge.Gateway("client","approve")
    def tearDown(self): self.p.stop();self.t.cleanup()
    def test_profile(self):
        _,r=self.g.submit({"action":"xlsx_profile","file":"test.xlsx"})
        self.assertEqual(r["state"],"completed")
        self.assertEqual(r["result"]["sheets"][0]["name"],"Imax")
    def test_screen(self):
        _,r=self.g.submit({"action":"imax_screen","file":"test.xlsx","map":M})
        self.assertEqual(r["state"],"completed")
        self.assertEqual(r["result"]["valid_rows"],3)
        self.assertEqual(r["result"]["invalid_row_preview"],[4])
        self.assertEqual(r["result"]["at_or_above_rated"],1)
    def test_report(self):
        _,j=self.g.submit({"action":"write_imax_report","file":"test.xlsx","map":M})
        self.assertEqual(j["state"],"pending")
        self.assertEqual(list((self.root/"output").iterdir()),[])
        r=self.g.decide(j["id"],"approve")
        self.assertEqual(r["state"],"completed")
        out=self.root/"output"/r["result"]["file"]
        self.assertEqual(x.workbook(out.read_bytes())["Imax"][3][5],104)
        with zipfile.ZipFile(out) as f:
            self.assertIsNone(f.testzip())
            self.assertNotIn(b"<f>",f.read("xl/worksheets/sheet1.xml"))
        try: import openpyxl
        except ImportError: return
        book=openpyxl.load_workbook(out,read_only=True)
        try:
            self.assertEqual(book["Imax"]["B4"].value,"=literal")
            self.assertEqual(book["Imax"]["B4"].data_type,"s")
        finally: book.close()
    def test_changed(self):
        _,j=self.g.submit({"action":"write_imax_report","file":"test.xlsx","map":M})
        self.f.write_bytes(b"changed")
        self.assertEqual(self.g.decide(j["id"],"approve")["state"],"failed")
        self.assertEqual(list((self.root/"output").iterdir()),[])
    def test_paths_mapping(self):
        for name in ("../test.xlsx","C:\\test.xlsx","test.xlsx:stream"):
            with self.assertRaises(bridge.Fault): self.g.submit({"action":"xlsx_profile","file":name})
        with self.assertRaises(bridge.Fault): self.g.submit({"action":"imax_screen","file":"test.xlsx","map":dict(M,rated=2)})
    def test_external_workbook(self):
        try: import openpyxl
        except ImportError: self.skipTest("optional independent parser")
        book=openpyxl.Workbook(); sh=book.active;sh.title="Imax"
        sh.append(["Tram","Imax","Rated","Owner"]);sh.append(["A",120,100,"DL"]);sh.append(["B","=1+1",30,"DL"])
        path=self.root/"inbox"/"external.xlsx";book.save(path);book.close()
        _,r=self.g.submit({"action":"imax_screen","file":"external.xlsx","map":M})
        self.assertEqual(r["state"],"completed")
        self.assertEqual(r["result"]["at_or_above_rated"],1)
        self.assertEqual(r["result"]["invalid_rows"],1)
    def test_reject_dtd(self):
        with zipfile.ZipFile(self.f,"w") as z:z.writestr("xl/workbook.xml",'<!DOCTYPE x [<!ENTITY e "x">]><x/>')
        _,r=self.g.submit({"action":"xlsx_profile","file":"test.xlsx"})
        self.assertEqual(r["state"],"failed")
if __name__=="__main__":unittest.main()
