from pathlib import Path
import math, json, sys
import pymupdf as f
ROOT=Path(__file__).resolve().parents[1]
OUT=ROOT/'submission'
OUT.mkdir(exist_ok=True)
FONT=Path('C:/Windows/Fonts')
normal=FONT/'segoeui.ttf'; bold=FONT/'segoeuib.ttf'
if not normal.exists():
    normal=Path('/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf')
    bold=Path('/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf')
def rgb(h): return tuple(int(h.strip('#')[i:i+2],16)/255 for i in (0,2,4))
Y='B9DF64'; DK='112622'; FG='172D28'; M='4C625A'; S='C5D1C6'; PAPER='F7F7EE'; PALE='E7EFE1'; TEAL='147456'; WT='F7FBF1'; OR='A45732'; D2='204138'; L='AEC3AC'
def prep(pg):
    pg.insert_font(fontname='regular',fontfile=str(normal));pg.insert_font(fontname='bold',fontfile=str(bold))
def t(pg,x,y,st,sz=18,c=FG,b=False):
    # y is the baseline. Verify the chosen string fits the page.
    font=f.Font(fontfile=str(bold if b else normal))
    if x+font.text_length(st,fontsize=sz)>pg.rect.width+0.1: raise ValueError((y,x,sz,st))
    pg.insert_text((x,y),st,fontname='bold' if b else 'regular',fontsize=sz,color=rgb(c))
def bl(pg,x,y,lines,sz=18,c=FG,b=False,sp=None):
    for i,line in enumerate(lines):t(pg,x,y+i*(sp or sz*1.4),line,sz,c,b)
def r(pg,x,y,w,h,fill,stroke=None):
    pg.draw_rect(f.Rect(x,y,x+w,y+h),fill=rgb(fill),color=rgb(stroke) if stroke else None,width=0.8)
def ln(pg,x1,y1,x2,y2,c=S,w=1):
    pg.draw_line((x1,y1),(x2,y2),color=rgb(c),width=w)
def dot(pg,x,y,rad,fill,stroke=None,w=1):
    pg.draw_circle((x,y),rad,fill=rgb(fill),color=rgb(stroke) if stroke else None,width=w)
def arrow(pg,x,y,x2,y2,c=TEAL,w=2):
    ln(pg,x,y,x2,y2,c,w);a=math.atan2(y2-y,x2-x);a1=a+math.pi*0.83;a2=a-math.pi*0.83
    ln(pg,x2,y2,x2+8*math.cos(a1),y2+8*math.sin(a1),c,w);ln(pg,x2,y2,x2+8*math.cos(a2),y2+8*math.sin(a2),c,w)
def base(doc,n=None):
    p=doc.new_page(width=960,height=540);prep(p);r(p,0,0,960,540,PAPER)
    if n:
        ln(p,50,505,910,505,S,0.75);t(p,50,524,'TraceSOC   /   AICUXORA   /   Cybersecurity PS-08',10,M);t(p,870,524,f'{n:02d} / 08',10,M)
    return p
def header(p,sec,title,sub):
    t(p,50,40,sec.upper(),11,TEAL,True);t(p,48,92,title,33,FG,True);t(p,50,130,sub,18,M)
def bs(p,x,y,k,title,sub):
    t(p,x,y,k,11,TEAL,True);t(p,x,y+32,title,20,FG,True);bl(p,x,y+61,sub,16,M)
def spine(p,y,labels,coords):
    ln(p,coords[0],y,coords[-1],y,TEAL,3)
    for x,(key,name) in zip(coords,labels):
        dot(p,x,y,6,Y,TEAL,1.5);t(p,x-10,y-19,key,13,TEAL,True);t(p,x-10,y+30,name,14,FG,True)
def arch():
    d=f.open();p=d.new_page(width=1200,height=770);prep(p);r(p,0,0,1200,770,PAPER)
    r(p,0,0,1200,143,DK);t(p,47,39,'TRACESOC   /   SYSTEM ARCHITECTURE   /   PS-08',13,Y,True)
    t(p,44,97,'How records become a reviewable case',39,WT,True)
    t(p,48,126,'Local browser computation, from untrusted input to a human-reviewed case report.',16,L)
    # delivery lane
    t(p,47,189,'01    LOCAL DELIVERY',13,TEAL,True);t(p,47,221,'Node.js static server',21,FG,True)
    t(p,47,248,'127.0.0.1 serves the UI, modules and bundled sample.',15,M)
    arrow(p,598,225,667,225);t(p,687,220,'Browser workbench',21,FG,True)
    t(p,687,248,'The analyst imports a local file or loads the sample.',15,M)
    ln(p,47,276,1153,276)
    t(p,47,310,'02    INSIDE THE BROWSER',13,TEAL,True)
    parts=[('A','Parse','JSON / NDJSON / CSV','Reject malformed input.','ingest.mjs'),
           ('B','Normalize','UTC time, source, identity','Preserve source record IDs.','ingest.mjs'),
           ('C','Correlate','Deduplicate. Bound time.','Separate conflicting identities.','engine.mjs'),
           ('D','Annotate','Rules label observed activity.','Candidate tags cite evidence.','techniques.mjs')]
    for i,(tag,title,l1,l2,mod) in enumerate(parts):
        x=47+i*283
        r(p,x,345,255,151,PALE);dot(p,x+21,367,10,TEAL);t(p,x+17.1,371,tag,10,WT,True)
        t(p,x+40,373,title,20,FG,True);t(p,x+15,410,l1,14,FG);t(p,x+15,435,l2,14,FG);t(p,x+15,473,mod,12,M)
        if i<3:arrow(p,x+256,421,x+279,421)
    t(p,47,537,'03    REVIEW AND OUTPUT',13,TEAL,True)
    t(p,47,575,'Evidence graph + timeline',21,FG,True);bl(p,47,604,['Nodes are observed records. Inferred links carry a reason,','elapsed time and the two supporting node IDs.'],15,M)
    ln(p,600,554,600,644,S);t(p,639,575,'Analyst decision',21,FG,True);bl(p,639,604,['Review the recommendation, then export locally. Approval','records a simulated decision. It cannot act on a host.'],15,M)
    r(p,0,676,1200,94,DK);t(p,47,712,'BOUNDARY',12,Y,True);t(p,47,742,'No cloud API, database, host agent or live response connector.',18,WT,True)
    t(p,775,739,'Import limit: 2 MiB per file / 10,000 rows',16,L)
    p.get_pixmap(matrix=f.Matrix(1.55,1.55)).save(OUT/'Architecture.png');d.close()
def deck():
    doc=f.open();p=base(doc);r(p,0,0,960,540,DK)
    t(p,52,52,'AICUXORA   /   CYBERSECURITY PS-08',13,Y,True)
    t(p,48,205,'TraceSOC',69,WT,True)
    bl(p,52,270,['Which alerts belong','to the same case?'],31,WT,False,43)
    bl(p,53,407,['A local workbench for reconstructing activity','from security logs and inspecting the evidence.'],17,L,False,25)
    # Linework represents distinct recordings converging to one time axis.
    for j in range(4):
        c=[L,Y,'68B59B','D7B790'][j];y=125+j*72
        ln(p,540,y,625,y,c,1.5);ln(p,625,y,695,255,c,1.5);dot(p,548,y,5,c)
        for dx in [14,30,43]:ln(p,553+dx,y-7,553+dx,y+7,c,.7)
    ln(p,695,255,901,255,Y,2.5)
    for j in range(5):dot(p,701+45*j,255,6 if j<4 else 10,DK,Y,2)
    t(p,541,451,'CONCEPTUAL TRACE   /   OBSERVATIONS TO CASE',10,L)
    p=base(doc,2);header(p,'The analyst’s question','A single address can belong to two stories','A campus IT analyst receives these records within one minute of each other.')
    # actual demo time vals provided by script, exact reread
    rows=json.loads((ROOT/'data/demo.json').read_text(encoding='utf-8-sig'))
    ix={x.get('record_id'):x for x in rows}
    for idx,(k,action) in enumerate([('A1','Sign-in fails'),('B1','Other user signs in'),('A4','Remote sign-in succeeds')]):
        y=185+idx*66;e=ix[k];ln(p,50,y+43,569,y+43);t(p,52,y+14,e['timestamp'][11:19],16,TEAL,True);t(p,163,y+14,action,17,FG,True);t(p,163,y+37,e['host']+'   /   '+e['session'],14,M)
    r(p,602,174,308,212,DK);t(p,625,211,'Why the middle row matters',18,Y,True)
    bl(p,625,250,['It belongs to a different','workstation and session.','A short time gap alone','would put it in the wrong case.'],16,WT,False,25)
    bl(p,51,425,['The three records come from the bundled synthetic replay.','No entry, by itself, proves an intrusion.'],16,M,False,23)
    p=base(doc,3);header(p,'The implementation','The analyst’s browser does the reconstruction','Node serves static files on loopback. Imported logs stay in the browser.')
    for i,(lab,desc,sub) in enumerate([('01','Ingest','Read bounded local files.'),('02','Normalize','Map time and identities.'),('03','Correlate','Match scoped evidence.'),('04','Review','Inspect evidence links.')]):
        x=50+i*221;t(p,x,226,lab,33,TEAL,True);t(p,x,269,desc,25,FG,True);t(p,x,303,sub,15,M)
        if i<3:arrow(p,x+60,215,x+191,215,S,1.4)
    ln(p,50,349,910,349)
    bs(p,50,382,'INPUT','Four source families',['Authentication, endpoint, firewall and network.'])
    bs(p,535,382,'OUTPUT','Reports leave by choice',['Export evidence or a redacted summary locally.'])
    p=base(doc,4);header(p,'Evidence detail','Show why the events were linked','Nine observed events form the main work-17 case in the synthetic sample.')
    # first-to-last times are from actual records, keyed by source id
    spine(p,243,[('A4','Remote sign-in'),('E1','Process start'),('E2','Service change'),('N1','DNS query'),('N2','Transfer')],[60,260,461,660,844])
    t(p,51,327,'Illustrated subset of the case; intervening observations are omitted.',14,M)
    r(p,50,354,860,113,PALE);t(p,70,384,'What the link means',18,FG,True)
    bl(p,70,413,['The records share a dataset, tenant, host and session within the allowed time window.','Direction follows the clock. It does not establish that the process caused the transfer.'],17,FG,False,26)
    p=base(doc,5);header(p,'The reviewer’s decision','Keep observation separate from interpretation','A candidate ATT&CK label helps organize a review. It cannot establish intent.')
    bs(p,50,205,'OBSERVED','A process starts',['Record E1 names PowerShell.','A legitimate administrator could','produce the same observation.'])
    bs(p,360,205,'INFERRED','A capability matches',['The local rule suggests T1059.001.','The reviewer can inspect the','source evidence and rationale.'])
    bs(p,674,205,'DECIDED','A human reviews',['Compare with approved changes.','A simulated review never runs a','command or alters a workstation.'])
    ln(p,50,376,910,376)
    bl(p,50,408,['Missing source? Remove endpoint records from the replay and inspect what remains.','The workbench does not fill a gap by inventing a process start.'],17,M,False,27)
    p=base(doc,6);header(p,'Measured on the bundled replay','17 records become six groups for review','These are queue counts for one synthetic example, not a field detection rate.')
    for i,(num,meaning,sub) in enumerate([('17','Input records','Four source families'),('16','Distinct events','One repeated record'),('6','Review groups','Includes isolated events')]):
        x=50+i*300;t(p,x,260,num,69,TEAL,True);t(p,x,303,meaning,22,FG,True);t(p,x,332,sub,16,M)
    r(p,50,364,860,105,DK);t(p,71,397,'Compression: 1 - 6/17 = 64.7%',21,Y,True);bl(p,71,430,['Fewer groups do not automatically mean better groups. Compare related-event recall and','false merges against simple baselines in the separate acceptance benchmark.'],15,WT,False,22)
    p=base(doc,7);header(p,'Independent synthetic checks','Time alone joins unrelated records','The separate grouping test contains 16 input rows and 10 related event pairs.')
    bench=json.loads((ROOT/'docs'/'benchmark-results.json').read_text(encoding='utf-8-sig'));g=bench['synthetic']['grouping'];boundary=bench['synthetic']['boundary']['engine'];mp=bench['synthetic']['mapping'];pub=bench['publicReplay']
    left=50;cent=466;right=732
    for x,s in [(left,'Grouping method'),(cent,'Related pairs found'),(right,'Wrong pairs joined')]:t(p,x,187,s,16,M,True)
    for i,(label,sc) in enumerate([('TraceSOC scoped rules',g['engine']),('Time buckets after deduplication',g['baseline'])]):
        y=208+i*48;r(p,50,y,860,40,PALE if i==0 else PAPER);t(p,59,y+26,label,17,FG,True);t(p,cent,y+26,f"{sc['tp']} / {sc['tp']+sc['fn']}",17,FG,True);t(p,right,y+26,str(sc['fp']),17,FG,True)
    ln(p,50,314,910,314)
    t(p,50,345,'The hard case',19,FG,True);t(p,50,375,f"In a second fixture, scoped rules recovered {boundary['tp']} of {boundary['tp']+boundary['fn']} relationships. Missing identity and a host change split the others.",14,M)
    t(p,50,412,'Mapping and public evidence',19,FG,True)
    bl(p,50,440,[f"{mp['techniques']['mappedRows']} of {mp['rows']} synthetic rows had an expected technique candidate. The other {mp['techniques']['correctAbstentions']} correctly received none.",
                   f"The public LANL sample yielded {pub['accepted']}/{pub['actualRows']} accepted records and {pub['inferredEdges']} links. It has no incident labels."],15,M,False,24)
    p=base(doc,8);header(p,'Reproduce the result','A review starts with one local command','Requires Node.js 20 or later and a modern browser. No package install is needed.')
    r(p,50,166,526,166,DK);t(p,70,202,'FROM THE PROJECT DIRECTORY',11,Y,True);t(p,69,254,'npm start',34,WT,True);t(p,70,299,'Open http://127.0.0.1:4173',19,L)
    t(p,607,197,'Judge’s walkthrough',20,FG,True);bl(p,607,234,['1. Open the work-17 case.','2. Inspect a link and both records.','3. Hide an expected source.','4. Review a simulated response.'],16,M,False,28)
    ln(p,50,366,910,366)
    t(p,50,406,'What to validate next',20,FG,True);bl(p,50,435,['More independent labeled datasets and analyst reviews should precede any operational use.','Reproduce the current checks with npm test and npm run benchmark.'],16,M,False,26)
    doc.set_metadata({'title':'TraceSOC: Reconstructing activity from SOC alerts','author':'TraceSOC project','subject':'AICUXORA PS-08 build demonstration'})
    doc.subset_fonts();doc.save(OUT/'TraceSOC-Pitch.pdf',garbage=4,deflate=True)
if __name__=='__main__':
    arch();deck()

