"""Small, bounded, non-executing OOXML reader and Imax screening report."""
import hashlib, io, math, posixpath, re, stat, unicodedata, uuid, zipfile
from collections import Counter
from xml.etree import ElementTree as ET
from file_tasks import plain, directory

NS="http://schemas.openxmlformats.org/spreadsheetml/2006/main"
R="http://schemas.openxmlformats.org/officeDocument/2006/relationships"
P="http://schemas.openxmlformats.org/package/2006/relationships"
MAX_BYTES=10*1024*1024
NAME=re.compile(r"[^/\\:\x00-\x1f<>|?*\x22]{1,150}\.xlsx$",re.I)
def valid_name(n):
    return isinstance(n,str) and bool(NAME.fullmatch(n)) and not n.startswith(".")
def load(root,name):
    directory(root)
    if not valid_name(name): raise ValueError("Only inbox XLSX filenames allowed")
    path=root/name
    s=plain(path)
    if not stat.S_ISREG(s.st_mode) or s.st_nlink!=1 or s.st_size>MAX_BYTES: raise ValueError("Invalid XLSX file")
    with path.open("rb") as f: raw=f.read(MAX_BYTES+1)
    if len(raw)>MAX_BYTES: raise ValueError("File too large")
    return raw
def inventory(root, ext):
    directory(root)
    found=[]
    for p in sorted(root.iterdir(),key=lambda x:x.name.casefold())[:300]:
        try:
            s=plain(p)
            if p.suffix.lower() in ext and stat.S_ISREG(s.st_mode) and s.st_nlink==1 and s.st_size<=MAX_BYTES:
                found.append({"name":p.name,"bytes":s.st_size})
        except (OSError,ValueError): pass
    return {"files":found}
def n(tag): return "{"+NS+"}"+tag
def xml(z,name):
    raw=z.read(name)
    if re.search(br"<!\s*(?:DOCTYPE|ENTITY)",raw,re.I) or b"\x00" in raw:
        raise ValueError("Unsupported XML encoding or DTD")
    return ET.fromstring(raw)
def text(el):
    return "".join(t.text or "" for t in el.iter(n("t")))[:300] if el is not None else ""
def colnum(s):
    m=re.fullmatch(r"([A-Z]{1,3})([1-9][0-9]{0,5})",s or "")
    if not m: raise ValueError("Invalid cell coordinate")
    k=0
    for a in m[1]: k=k*26+ord(a)-64
    return k,int(m[2])
def workbook(raw):
    with zipfile.ZipFile(io.BytesIO(raw)) as z:
        infos=z.infolist()
        if len(infos)>1000 or sum(i.file_size for i in infos)>32*1024*1024 or len({i.filename for i in infos})!=len(infos):
            raise ValueError("XLSX archive limit")
        if any(i.flag_bits&1 or i.filename.lower().endswith("vbaproject.bin") for i in infos):
            raise ValueError("Encrypted or macro workbook not allowed")
        wb=xml(z,"xl/workbook.xml")
        rels=xml(z,"xl/_rels/workbook.xml.rels")
        targets={x.get("Id"):x for x in rels}
        strings=[]
        if "xl/sharedStrings.xml" in z.namelist():
            strings=[text(si) for si in xml(z,"xl/sharedStrings.xml").findall(n("si"))]
        sheets={}
        total=0
        for sh in wb.findall(".//"+n("sheet")):
            label=sh.get("name")
            if not label or label in sheets or len(sheets)>=20: raise ValueError("Invalid sheet list")
            rel=targets[sh.get("{"+R+"}id")]
            if rel.get("TargetMode")=="External" or not rel.get("Type","").endswith("/worksheet"): continue
            target=rel.get("Target","")
            path=posixpath.normpath(target.lstrip("/") if target.startswith("/") else "xl/"+target)
            if not path.startswith("xl/worksheets/") or not path.endswith(".xml"): raise ValueError("Unexpected worksheet path")
            rows={}
            for row in xml(z,path).findall(".//"+n("row")):
                total+=1
                if total>50000: raise ValueError("Too many rows")
                cells={}
                ri=int(row.get("r","0"))
                if not 1<=ri<=100000 or ri in rows: raise ValueError("Invalid row")
                for c in row.findall(n("c")):
                    co,cr=colnum(c.get("r"))
                    if cr!=ri or co>100 or co in cells: raise ValueError("Invalid cell or >100 columns")
                    typ=c.get("t","n"); v=c.findtext(n("v")) or ""
                    if c.find(n("f")) is not None: val=None  # Never evaluate formulas or trust stale caches.
                    elif typ=="s": val=strings[int(v)] if v else None
                    elif typ=="inlineStr": val=text(c.find(n("is")))
                    elif typ in ("str","d"): val=v[:300]
                    elif typ=="n":
                        try: val=float(v); val=val if math.isfinite(val) else None
                        except ValueError: val=None
                    else: val=None
                    cells[co]=val
                if any(v is not None and v!="" for v in cells.values()): rows[ri]=cells
            sheets[label]=rows
        return sheets
def profile(raw):
    sheets=workbook(raw)
    return {"sheets":[{"name":name,"nonblank_rows":len(rows),
                      "preview":[{"row":i,"cells":{str(k):(v[:120] if isinstance(v,str) else v) for k,v in list(cells.items())[:20] if v is not None}} for i,cells in sorted(rows.items())[:5]]}
                     for name,rows in sheets.items()],"note":"Formula cells are not evaluated; use values-only copy when needed.","sha256":hashlib.sha256(raw).hexdigest()}
def normalized_header(value):
    if not isinstance(value,str): return ""
    value=unicodedata.normalize("NFKD",value.casefold().replace("đ","d"))
    value="".join(c for c in value if not unicodedata.combining(c))
    return re.sub(r"[^a-z0-9]+"," ",value).strip()

HEADER_ALIASES={
    "station":{"tram","ten tram","ten tba","tba","station","ma tram","ma tba"},
    "imax":{"imax","imax a","i max","i max a","dong dien cuc dai a","dong dien lon nhat a"},
    "rated":{"rated","rated a","dinh muc","dinh muc a","i dinh muc","i dinh muc a","dong dien dinh muc","dong dien dinh muc a","idm","idm a","i dm a"},
    "owner":{"owner","so huu","chu so huu","doi tuong so huu","loai so huu"},
}
def suggest_mapping(raw):
    candidates=[]; ambiguous=[]
    for name,rows in workbook(raw).items():
        # Look at the first 20 nonblank rows only; do not auto-select or infer units.
        for ri,cells in sorted(rows.items())[:20]:
            matches={k:[c for c,v in cells.items() if normalized_header(v) in aliases] for k,aliases in HEADER_ALIASES.items()}
            if not all(matches[k] for k in ("station","imax","rated")): continue
            if any(len(v)>1 for v in matches.values()):
                ambiguous.append({"sheet":name,"header_row":ri,"matches":matches})
                continue
            m={"sheet":name,"header_row":ri,**{k:v[0] for k,v in matches.items() if v}}
            mapping(m)
            candidates.append({"map":m,"headers":{k:cells[v] for k,v in m.items() if k in HEADER_ALIASES}})
    return {"state":"single_candidate" if len(candidates)==1 and not ambiguous else "review_required",
            "candidates":candidates[:20],"candidate_count":len(candidates),
            "ambiguous":ambiguous[:20],"ambiguous_count":len(ambiguous),
            "sha256":hashlib.sha256(raw).hexdigest(),
            "note":"Exact header aliases only. Review station identity and confirm both current columns are A; no automatic screening or write."}
def mapping(m):
    required={"sheet","header_row","station","imax","rated"}
    if not isinstance(m,dict) or not required<=set(m) or set(m)-required-{"owner"}:
        raise ValueError("Map needs sheet, header_row, station, imax, rated (optional owner)")
    if not isinstance(m["sheet"],str) or not 1<=len(m["sheet"])<=100: raise ValueError("Invalid sheet")
    if type(m["header_row"]) is not int or not 1<=m["header_row"]<=100000: raise ValueError("Invalid header row")
    cols=[m[k] for k in ("station","imax","rated","owner") if k in m]
    if any(type(x) is not int or not 1<=x<=100 for x in cols) or len(set(cols))!=len(cols): raise ValueError("Invalid/duplicate mapped columns")
    return m
def screen(raw,m):
    m=mapping(m); rows=workbook(raw).get(m["sheet"])
    if rows is None or m["header_row"] not in rows: raise ValueError("Sheet/header not found")
    hdr=rows[m["header_row"]]
    cols=[m[k] for k in ("station","imax","rated","owner") if k in m]
    if any(not isinstance(hdr.get(c),str) or not hdr[c].strip() for c in cols): raise ValueError("Mapped header missing")
    valid=[]; invalid=[]
    for i,row in sorted(rows.items()):
        if i<=m["header_row"]: continue
        sta=row.get(m["station"]); im=row.get(m["imax"]); rated=row.get(m["rated"]); owner=row.get(m["owner"]) if "owner" in m else None
        if not isinstance(sta,str) or not sta.strip() or type(im) is not float or type(rated) is not float or im<0 or rated<=0:
            invalid.append(i); continue
        percent=100*im/rated
        if not math.isfinite(percent): invalid.append(i); continue
        valid.append([i,sta,im,rated,round(percent,2),owner or "", "Kiem tra" if im>=rated else "Duoi dinh muc"])
    # This arithmetic flag is not an engineering conclusion; no switching recommendations.
    counts=Counter(x[1].strip().casefold() for x in valid)
    ownership=Counter(str(x[5]) or "(trong)" for x in valid)
    groups=Counter(str(x[5]) or "(trong)" for x in valid if x[6]=="Kiem tra")
    priority=sorted((x for x in valid if x[6]=="Kiem tra"),key=lambda x:(-x[2]/x[3],x[0]))[:20]
    return valid,invalid,{"duplicate_station_names":sum(v>1 for v in counts.values()),"ownership_counts_top20":dict(ownership.most_common(20)),"at_or_above_rated_by_owner_top20":dict(groups.most_common(20)),"priority_preview":[{"source_row":x[0],"station":x[1],"imax_a":x[2],"rated_a":x[3],"ratio_pct":x[4],"owner":x[5]} for x in priority],"valid_rows":len(valid),"invalid_rows":len(invalid),"at_or_above_rated":sum(x[6]=="Kiem tra" for x in valid),"invalid_row_preview":invalid[:30],"mapped_headers":{str(c):hdr[c] for c in cols},"sha256":hashlib.sha256(raw).hexdigest(),"note":"Imax/rated, same unit A; screening only, not a dispatch or technical conclusion."}
def write_xlsx(path, rows):
    ET.register_namespace("",NS)
    ws=ET.Element(n("worksheet")); sd=ET.SubElement(ws,n("sheetData"))
    for ri,vals in enumerate(rows,1):
        rr=ET.SubElement(sd,n("row"),r=str(ri))
        for co,v in enumerate(vals,1):
            c=ET.SubElement(rr,n("c"),r=chr(64+co)+str(ri))
            if type(v) in (int,float): ET.SubElement(c,n("v")).text=str(v)
            else:
                c.set("t","inlineStr"); ET.SubElement(ET.SubElement(c,n("is")),n("t")).text=re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f\ufffe\uffff]","",str(v or ""))
    with path.open("xb") as f, zipfile.ZipFile(f,"w",zipfile.ZIP_DEFLATED) as z:
        z.writestr("[Content_Types].xml",'<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/><Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/><Override PartName="/xl/worksheets/sheet1.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/></Types>')
        z.writestr("_rels/.rels",f'<Relationships xmlns="{P}"><Relationship Id="rId1" Type="{R}/officeDocument" Target="xl/workbook.xml"/></Relationships>')
        z.writestr("xl/workbook.xml",f'<workbook xmlns="{NS}" xmlns:r="{R}"><sheets><sheet name="Imax" sheetId="1" r:id="rId1"/></sheets></workbook>')
        z.writestr("xl/_rels/workbook.xml.rels",f'<Relationships xmlns="{P}"><Relationship Id="rId1" Type="{R}/worksheet" Target="worksheets/sheet1.xml"/></Relationships>')
        z.writestr("xl/worksheets/sheet1.xml",ET.tostring(ws,encoding="utf-8",xml_declaration=True))
def report(raw,m,sha,out):
    if hashlib.sha256(raw).hexdigest()!=sha: raise ValueError("Source changed after request")
    valid,invalid,summary=screen(raw,m)
    directory(out)
    path=out/("Imax_screen_"+uuid.uuid4().hex[:12]+".xlsx")
    rows=[["Dòng nguồn","Trạm","Imax (A)","Định mức (A)","Tỷ lệ (%)","Sở hữu","Sàng lọc"]]+valid
    rows += [[i,"","","","","","Thiếu hoặc sai dữ liệu"] for i in invalid]
    write_xlsx(path,rows)
    return dict(summary,file=path.name,folder="data/output")
