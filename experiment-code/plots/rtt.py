from pathlib import Path
import csv,json,hashlib,os
DATA=Path(__file__).resolve().parents[2]/'experimental-data'/'rtt'
P=Path(os.environ.get('FIGURE_OUTPUT', 'figure-output')).resolve()/'rtt'
P.mkdir(parents=True,exist_ok=True)
os.environ['MPLCONFIGDIR']=str(P/'.mplconfig')
import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt
from matplotlib.lines import Line2D
from matplotlib.ticker import FuncFormatter,NullFormatter
T=DATA/'tls-figure-input.csv';I=DATA/'ike-descriptive.csv'
def read(p):
 with p.open() as f:return list(csv.DictReader(f))
tls={(r['configuration'],int(r['added_rtt_ms'])):r for r in read(T)}
ike={(r['configuration'],int(r['added_rtt_ms']),r['build']):r for r in read(I)}
rtt=[0,1,2,5,10,20,50,100];cfgs=['hybrid-mldsa','pure-mldsa','pure-falcon'];colors=['#1f77b4','#d62728','#2ca02c']
plt.rcParams.update({'font.family':'serif','font.serif':['Times New Roman','Times','DejaVu Serif'],'font.size':7,'axes.labelsize':7,'axes.titlesize':8,'axes.linewidth':.6,'xtick.labelsize':6,'ytick.labelsize':6,'svg.fonttype':'none','pdf.fonttype':42,'savefig.facecolor':'white'})
fig=plt.figure(figsize=(122/25.4,91/25.4));axes=[fig.add_axes([.105,.31,.365,.60]),fig.add_axes([.61,.31,.365,.60])];points=[]
for protocol,ax in zip(['TLS','IKEv2/IPsec'],axes):
 inset=ax.inset_axes([.40,.12,.55,.37])
 for cfg,color in zip(cfgs,colors):
  for build,marker,style in [('refc','s','-'),('fullneon','o','--')]:
   vals=[float(tls[cfg,r]['refc_median_window_cost_ms' if build=='refc' else 'full_neon_median_window_cost_ms']) if protocol=='TLS' else float(ike[cfg,r,build]['pooled_attempt_median_ms']) for r in rtt]
   line,=ax.plot(rtt,vals,color=color,ls=style,marker=marker,lw=.9,ms=2.5,mew=.65,mfc='white' if build=='refc' else color)
   assert list(line.get_ydata())==vals
   inset.plot(rtt[:4],vals[:4],color=color,ls=style,marker=marker,lw=.8,ms=2,mew=.5,mfc='white' if build=='refc' else color)
   points.extend({'protocol':protocol,'configuration':cfg,'build':build,'added_rtt_ms':r,'median_ms':v} for r,v in zip(rtt,vals))
 for a in [ax,inset]:
  a.set_yscale('log');a.grid(True,which='major',color='#d8d8d8',ls=':',lw=.5);a.set_axisbelow(True);a.yaxis.set_minor_formatter(NullFormatter());a.tick_params(length=2,width=.5,pad=2)
 ax.set(xlim=(-2,104),ylim=(.4,450) if protocol=='TLS' else (2,450),xlabel='Added RTT (ms)',title=('(a) TLS' if protocol=='TLS' else '(b) IKEv2/IPsec'))
 ax.set_xticks([0,20,50,100]);ax.set_ylabel('Median window-average\nconnection cost (ms)' if protocol=='TLS' else 'Median internal IKE\nestablishment latency (ms)',labelpad=3)
 inset.set(xlim=(-.15,5.2),ylim=(.45,32) if protocol=='TLS' else (2.2,25));inset.set_xticks([0,2,5]);inset.set_yticks([1,5,20] if protocol=='TLS' else [3,10,20]);inset.yaxis.set_major_formatter(FuncFormatter(lambda y,p:f'{y:g}'));inset.tick_params(labelsize=5.5,length=1.5,pad=1);inset.set_title('0–5 ms',fontsize=6,pad=2)
 for sp in inset.spines.values():sp.set_color('#888');sp.set_linewidth(.5)
handles=[Line2D([],[],color=c,lw=1.2,label=n) for c,n in zip(colors,['Hybrid / ML-DSA-65','ML-KEM-768 / ML-DSA-65','ML-KEM-768 / Falcon-512'])]
leg1=fig.legend(handles=handles,loc='lower center',bbox_to_anchor=(.51,.115),ncol=1,frameon=False,fontsize=6.8,handlelength=1.6,labelspacing=.3)
leg2=fig.legend(handles=[Line2D([],[],color='#333',ls='-',marker='s',ms=3,mfc='white',label='Ref-C'),Line2D([],[],color='#333',ls='--',marker='o',ms=3,label='Full-NEON')],loc='lower center',bbox_to_anchor=(.51,.045),ncol=2,frameon=False,fontsize=6.8,handlelength=2)
fig.canvas.draw();renderer=fig.canvas.get_renderer()
for leg in [leg1,leg2]:assert all(fig.bbox.contains(*p) for p in leg.get_window_extent(renderer).get_points())
for ext in ['pdf','svg','png']:fig.savefig(P/('RTT_horizontal.'+ext),dpi=400)
with (P/'plotted-points.csv').open('w',newline='') as f:w=csv.DictWriter(f,fieldnames=list(points[0]));w.writeheader();w.writerows(points)
(P/'FIGURE_CONTRACT.json').write_text(json.dumps({'purpose':'Horizontal layout of existingTLS and approvedcombinedIKE RTT observations','backend':'Python','archetype':'quantitative grid','width_mm':122,'height_mm':91,'data_unchanged':True,'distinct_metrics':True,'shared_config_colors':True,'no_new_inferential_statistics':True,'input_sha256':{str(x):hashlib.sha256(x.read_bytes()).hexdigest() for x in [T,I]}},indent=2))
