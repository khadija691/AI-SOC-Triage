from collections import Counter
from datetime import datetime, timezone
from io import BytesIO
from xml.sax.saxutils import escape
from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, LongTable
from reportlab.graphics.shapes import Drawing, Rect, String


def build_pdf(alerts, scope='Latest analysis'):
    out = BytesIO()
    navy = colors.HexColor('#142b45')
    styles = getSampleStyleSheet()
    styles.add(ParagraphStyle(name='Cell', fontName='Helvetica', fontSize=8, leading=10, splitLongWords=True))
    styles.add(ParagraphStyle(name='HeadCell', parent=styles['Cell'], textColor=colors.white, fontName='Helvetica-Bold'))
    def p(value, style='Cell'):
        return Paragraph(escape(str(value if value is not None else 'Not available')), styles[style])
    def table(headers, rows, widths):
        t = LongTable([[p(x,'HeadCell') for x in headers]] + [[p(x) for x in row] for row in rows], colWidths=widths, repeatRows=1)
        t.setStyle(TableStyle([('BACKGROUND',(0,0),(-1,0),navy),('ROWBACKGROUNDS',(0,1),(-1,-1),[colors.white,colors.HexColor('#edf3f8')]),('VALIGN',(0,0),(-1,-1),'TOP'),('TOPPADDING',(0,0),(-1,-1),6),('BOTTOMPADDING',(0,0),(-1,-1),6)]))
        return t
    counts=Counter(a['analysis']['priority'] for a in alerts)
    preds=Counter(a['analysis']['prediction'] for a in alerts)
    story=[p('SOC Sentinel','Title'),p('Security alert analysis report','Heading2'),p(scope+' | '+datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M UTC'),'Normal'),Spacer(1,12),table(['Records','AI malicious','AI normal','Not evaluated'],[[len(alerts),preds[1],preds[0],preds[None]]],[125]*4),Spacer(1,12),p('Risk distribution','Heading2')]
    d=Drawing(500,112)
    for i,(tier,col) in enumerate(zip(['Critical','High','Medium','Low'],['#b91c1c','#c2410c','#a16207','#15803d'])):
        y=90-i*25; n=counts[tier]; d.add(String(0,y+3,tier,fontSize=10)); d.add(Rect(85,y,350,13,fillColor=colors.HexColor('#e2e8f0'),strokeColor=None)); d.add(Rect(85,y,350*n/max(1,len(alerts)),13,fillColor=colors.HexColor(col),strokeColor=None)); d.add(String(445,y+3,str(n),fontSize=10))
    story += [d,p('Risk scoring','Heading2'),p('Risk = 35% severity + 30% confidence + 20% asset importance + 15% context. Critical >= 80; High >= 60; Medium >= 35; otherwise Low. Asset importance is fixed at zero. AI probability is not the risk score.','Normal'),Spacer(1,8),p('Ranked records','Heading2'),p('All exported records, sorted by descending risk. MITRE entries are evidence-based candidates, not confirmed techniques.','Normal'),Spacer(1,6)]
    rows=[]
    for a in sorted(alerts,key=lambda a:-a['analysis']['score']):
        z=a['analysis']; prob=z.get('ml_probability'); mitre=', '.join(str(m.get('id','')) for m in z.get('mitre',[])) or 'None supported'
        rows.append([a['alert_id'],a.get('description',''),{0:'Normal',1:'Malicious',None:'Not evaluated'}.get(z.get('prediction'),'Unknown'),f'{prob:.1%}' if prob is not None else 'N/A',f"{z['components']['confidence']:.1f}",f"{z['score']:.2f} / {z['priority']}",mitre,a.get('case_status','')])
    story.append(table(['Alert ID','Description','AI result','AI prob.','Conf. /100','Risk / priority','MITRE','Status'],rows,[91,105,55,43,43,60,55,48]))
    def footer(c,doc):
        c.setFont('Helvetica',8); c.setFillColor(navy); c.drawString(42,25,'SOC Sentinel | Academic decision support'); c.drawRightString(A4[0]-42,25,f'Page {doc.page}')
    SimpleDocTemplate(out,pagesize=A4,leftMargin=42,rightMargin=42,topMargin=36,bottomMargin=42,title='SOC Sentinel Security Alert Report').build(story,onFirstPage=footer,onLaterPages=footer)
    return out.getvalue()
