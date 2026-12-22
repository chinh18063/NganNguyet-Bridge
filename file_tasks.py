"""Non-recursive, bounded, local task workspace. No arbitrary path or code."""
import csv
import hashlib
import io
import math
import os
from pathlib import Path
import re
import stat
import uuid
import zipfile
from xml.etree import ElementTree as ET

MAX_FILE=5*1024*1024
MAX_ROWS=50000
MAX_COLS=100
NAME=re.compile(r"[^/\\:\x00-\x1f]{1,160}\.csv$",re.I)
def plain(path):
    s=path.lstat()
    if stat.S_ISLNK(s.st_mode) or getattr(s,"st_file_attributes",0)&0x400:
        raise ValueError("Links/reparse points not permitted")
    return s
def directory(path):
    if not stat.S_ISDIR(plain(path).st_mode):
        raise ValueError("Invalid workspace directory")
    return path
def file_path(root,name):
    directory(root)
    if not isinstance(name,str) or not NAME.fullmatch(name) or name.startswith(".") or name.endswith(" "):
        raise ValueError("Only direct CSV file names are permitted")
    p=root/name
    s=plain(p)
    if not stat.S_ISREG(s.st_mode) or s.st_nlink!=1 or s.st_size>MAX_FILE:
        raise ValueError("Invalid file or exceeds 5 MiB")
    return p
def inventory(root):
    directory(root)
    results=[]
    for p in sorted(root.iterdir(),key=lambda p:p.name.casefold())[:200]:
        try:
            file_path(root,p.name)
            results.append({"name":p.name,"bytes":p.stat().st_size})
        except (ValueError,OSError):
            continue
    return {"files":results,"scope":"direct CSV files, max 200 entries, 5 MiB each"}
def load(root,name):
    p=file_path(root,name)
    with p.open("rb") as f:
        raw=f.read(MAX_FILE+1)
    if len(raw)>MAX_FILE:
        raise ValueError("File too large")
    return raw
def summarize(raw):
    text=raw.decode("utf-8-sig")
    try: dialect=csv.Sniffer().sniff(text[:8192],delimiters=",;\t")
    except csv.Error: dialect=csv.excel
    reader=csv.reader(io.StringIO(text,newline=""),dialect=dialect,strict=True)
    header=next(reader,None)
    if not header or len(header)>MAX_COLS or any(len(h)>120 or re.search(r"[\x00-\x08\x0b\x0c\x0e-\x1f\ufffe\uffff]",h) for h in header):
        raise ValueError("Invalid CSV header")
    count=0; malformed=0
    columns=[{"column":i+1,"header":h,"nonempty":0,"numeric":0,"min":None,"max":None} for i,h in enumerate(header)]
    for row in reader:
        count+=1
        if count>MAX_ROWS: raise ValueError("Too many rows")
        if len(row)!=len(columns): malformed+=1; continue
        for col,v in zip(columns,row):
            v=v.strip()
            if not v: continue
            col["nonempty"]+=1
            try: n=float(v)
            except ValueError: continue
            if not math.isfinite(n): continue
            col["numeric"]+=1
            col["min"]=n if col["min"] is None else min(col["min"],n)
            col["max"]=n if col["max"] is None else max(col["max"],n)
    return {"rows":count,"malformed_rows":malformed,"columns":columns,"sha256":hashlib.sha256(raw).hexdigest()}
def report(root,output,name,expected_hash):
    raw=load(root,name)
    summary=summarize(raw)
    if summary["sha256"]!=expected_hash: raise ValueError("Source file changed after approval request")
    directory(output)
    # Minimal editable Word report, purely text, no macros or external relationships.
    w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"
    ET.register_namespace("w",w)
    doc=ET.Element("{"+w+"}document")
    body=ET.SubElement(doc,"{"+w+"}body")
    def para(text,bold=False):
        p=ET.SubElement(body,"{"+w+"}p")
        r=ET.SubElement(p,"{"+w+"}r")
        rp=ET.SubElement(r,"{"+w+"}rPr")
        ET.SubElement(rp,"{"+w+"}rFonts",{"{"+w+"}ascii":"Times New Roman","{"+w+"}hAnsi":"Times New Roman"})
        ET.SubElement(rp,"{"+w+"}sz",{"{"+w+"}val":"28"})
        if bold: ET.SubElement(rp,"{"+w+"}b")
        ET.SubElement(r,"{"+w+"}t").text=text
    para("BÁO CÁO KIỂM TRA DỮ LIỆU CSV",True)
    para("Bản thống kê kỹ thuật tự động; không phải báo cáo hành chính đã phê duyệt.")
    para("Nguồn: "+name)
    para(f"Dòng dữ liệu: {summary['rows']}; dòng sai số cột: {summary['malformed_rows']}")
    para("SHA-256 nguồn: "+summary["sha256"])
    for c in summary["columns"]:
        para(f"Cột {c['column']} — {c['header']}: có dữ liệu {c['nonempty']}; số hợp lệ {c['numeric']}; min {c['min']}; max {c['max']}")
    sect=ET.SubElement(body,"{"+w+"}sectPr")
    ET.SubElement(sect,"{"+w+"}pgSz",{"{"+w+"}w":"11906","{"+w+"}h":"16838"})
    out=output/("CSV_report_"+uuid.uuid4().hex[:12]+".docx")
    with out.open("xb") as f:
        with zipfile.ZipFile(f,"w",zipfile.ZIP_DEFLATED) as z:
            z.writestr("[Content_Types].xml",'<?xml version="1.0" encoding="UTF-8"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/><Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/></Types>')
            z.writestr("_rels/.rels",'<?xml version="1.0"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/></Relationships>')
            z.writestr("word/document.xml",ET.tostring(doc,encoding="utf-8",xml_declaration=True))
    return {"file":out.name,"folder":"data/output","rows":summary["rows"],"source_sha256":expected_hash}

# Bounded retrieval from owner-selected local UTF-8 text; no persistent index or network path.
RAG_NAME=re.compile(r"[^/\\:\x00-\x1f]{1,120}\.(txt|md)$",re.I)
def knowledge_chunks(root):
    directory(root)
    chunks=[]
    for p in sorted(root.iterdir(),key=lambda p:p.name.casefold())[:100]:
        if not RAG_NAME.fullmatch(p.name) or p.name.startswith("."):continue
        s=plain(p)
        if not stat.S_ISREG(s.st_mode) or s.st_nlink!=1 or s.st_size>32768:continue
        with p.open("rb") as f: raw=f.read(32769)
        if len(raw)>32768:continue
        text=raw.decode("utf-8-sig")
        for i in range(0,len(text),700):
            part=text[i:i+850].strip()
            if part:chunks.append({"file":p.name,"offset":i,"text":part})
            if len(chunks)>24:raise ValueError("Knowledge set exceeds 24 chunks; narrow the folder")
    return chunks

def rag_rank(chunks, question, embed):
    vectors=embed([question]+[c["text"] for c in chunks])
    if len(vectors)!=len(chunks)+1:raise ValueError("Invalid embedding count")
    def unit(v):
        if not isinstance(v,list) or not 1<=len(v)<=4096 or any(type(x) not in (int,float) or not math.isfinite(x) for x in v):raise ValueError("Invalid embedding")
        norm=math.sqrt(sum(x*x for x in v))
        if not norm or not math.isfinite(norm):raise ValueError("Invalid embedding norm")
        return [x/norm for x in v]
    q=unit(vectors[0]); ranked=[]
    for c,v in zip(chunks,vectors[1:]):
        u=unit(v)
        if len(u)!=len(q):raise ValueError("Embedding dimensions differ")
        ranked.append(dict(c,score=round(sum(x*y for x,y in zip(q,u)),5)))
    return sorted(ranked,key=lambda c:-c["score"])[:3]
