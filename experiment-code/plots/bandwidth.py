"""Python-only paper-style bandwidth figures from audited summary tables."""
from pathlib import Path
import csv, hashlib, json, os
DATA=Path(__file__).resolve().parents[2]/'experimental-data'/'bandwidth'
P=Path(os.environ.get('FIGURE_OUTPUT', 'figure-output')).resolve()/'bandwidth'
P.mkdir(parents=True,exist_ok=True)
os.environ['MPLCONFIGDIR']=str(P/'.mplconfig')
import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt
from matplotlib.lines import Line2D
from matplotlib.ticker import NullFormatter
import numpy as np

def read(name):
    with (DATA/name).open() as f:return list(csv.DictReader(f))

def key(v):return '' if v=='' else f'{float(v):g}'

RATES=['','1000','100','10','5','1','0.5']
LABELS=['Unlimited','1000','100','10','5','1','0.5']
CFGS=['hybrid-mldsa','pure-mldsa','pure-falcon']
COLORS=['#1f77b4','#d62728','#2ca02c']
NAMES=['Hybrid / ML-DSA-65','ML-KEM-768 / ML-DSA-65','ML-KEM-768 / Falcon-512']
PROTOCOLS=['TLS','IKEv2/IPsec']
plt.rcParams.update({'font.family':'serif','font.serif':['Times New Roman','Times','DejaVu Serif'],
    'font.size':9,'axes.labelsize':9,'axes.titlesize':10,'axes.linewidth':.65,'xtick.labelsize':7.5,
    'ytick.labelsize':8,'svg.fonttype':'none','pdf.fonttype':42,'savefig.facecolor':'white'})

def axes_pair():
    fig=plt.figure(figsize=(180/25.4,100/25.4))
    return fig,[fig.add_axes([.085,.32,.37,.58]),fig.add_axes([.595,.32,.37,.58])]

def axis_style(ax,title):
    ax.set_xticks(range(7),LABELS)
    ax.set(xlim=(-.35,6.35),xlabel='Bandwidth per direction (Mbps)',title=title)
    ax.tick_params(length=2.5,width=.6,pad=3)
    ax.grid(True,which='major',color='#d8d8d8',ls=':',lw=.55)
    ax.set_axisbelow(True)

def legends(fig,builds):
    handles=[Line2D([],[],color=c,lw=1.4,label=n) for c,n in zip(COLORS,NAMES)]
    first=fig.legend(handles=handles,loc='lower center',bbox_to_anchor=(.525,.095 if builds else .065),
        ncol=1,frameon=False,fontsize=8,handlelength=1.8,labelspacing=.25)
    alllegs=[first]
    if builds:
        alllegs.append(fig.legend(handles=[Line2D([],[],color='#333',ls='-',marker='s',ms=3.5,mfc='white',label='Ref-C'),
            Line2D([],[],color='#333',ls='--',marker='o',ms=3.5,label='Full-NEON')],
            loc='lower center',bbox_to_anchor=(.525,.025),ncol=2,frameon=False,fontsize=8,handlelength=2.2))
    return alllegs

def export(fig,name,legs):
    fig.canvas.draw();renderer=fig.canvas.get_renderer()
    for leg in legs:
        assert all(fig.bbox.contains(*p) for p in leg.get_window_extent(renderer).get_points()), 'legend clipped'
    for ax in fig.axes:
        ticks=[t for t in ax.get_xticklabels() if ax.get_xlim()[0]<=t.get_position()[0]<=ax.get_xlim()[1]]
        ticks += [t for t in ax.get_yticklabels() if ax.get_ylim()[0]<=t.get_position()[1]<=ax.get_ylim()[1]]
        for artist in [ax.xaxis.label,ax.yaxis.label,ax.title]+ticks:
            if artist.get_visible() and artist.get_text():
                assert all(fig.bbox.contains(*p) for p in artist.get_window_extent(renderer).get_points()), (name,artist.get_text())
    for ext in ['pdf','svg','png','tiff']:
        fig.savefig(P/(name+'.'+ext),dpi=400 if ext=='png' else 600,
                    **({'pil_kwargs':{'compression':'tiff_lzw'}} if ext=='tiff' else {}))
    plt.close(fig)

def main():
    descriptive=read('bandwidth-descriptive.csv');effects=read('bandwidth-build-effects.csv')
    desc={(r['protocol'],r['configuration'],key(r['bandwidth_mbps']),r['build']):r for r in descriptive}
    ef={(r['protocol'],r['configuration'],key(r['bandwidth_mbps'])):r for r in effects}
    fig,axes=axes_pair();plotted=[]
    for protocol,ax,letter in zip(PROTOCOLS,axes,'ab'):
        for cfg,color in zip(CFGS,COLORS):
            for build,marker,style in [('refc','s','-'),('fullneon','o','--')]:
                vals=[float(desc[protocol,cfg,bw,build]['median_ms']) for bw in RATES]
                line,=ax.plot(range(7),vals,color=color,ls=style,marker=marker,lw=1.1,ms=3.5,mew=.8,
                    mfc='white' if build=='refc' else color)
                assert np.array_equal(line.get_ydata(),vals)
                plotted.extend(dict(figure='descriptive',protocol=protocol,configuration=cfg,build=build,
                    bandwidth_mbps=bw,median_ms=y) for bw,y in zip(RATES,vals))
        ax.set_yscale('log');ax.yaxis.set_minor_formatter(NullFormatter())
        ax.set_ylim((.4,500) if protocol=='TLS' else (1.5,700))
        assert all(ax.get_ylim()[0]<float(r['median_ms'])<ax.get_ylim()[1] for r in descriptive if r['protocol']==protocol)
        ax.set_ylabel('Median window-average\nconnection cost (ms)' if protocol=='TLS' else 'Median internal IKE\nestablishment latency (ms)',labelpad=4)
        axis_style(ax,f'({letter}) {protocol}')
    export(fig,'Bandwidth_horizontal',legends(fig,True))
    fig,axes=axes_pair()
    for protocol,ax,letter in zip(PROTOCOLS,axes,'ab'):
        for cfg,color,marker,offset in zip(CFGS,COLORS,['o','s','^'],[-.08,0,.08]):
            values=[ef[protocol,cfg,bw] for bw in RATES]
            ys=np.array([float(r['neon_reduction_percent']) for r in values])
            lo=np.array([float(r['relative_ci95_low_percent']) for r in values])
            hi=np.array([float(r['relative_ci95_high_percent']) for r in values])
            assert np.all(lo<=ys) and np.all(ys<=hi)
            ax.errorbar(np.arange(7)+offset,ys,yerr=[ys-lo,hi-ys],color=color,marker=marker,ms=3.5,
                lw=.9,elinewidth=.8,capsize=2,capthick=.8)
        ax.axhline(0,color='#666',lw=.7,ls='--');ax.set_ylabel('Full-NEON cost reduction (%)',labelpad=4)
        axis_style(ax,f'({letter}) {protocol}')
    export(fig,'Bandwidth_build_effects',legends(fig,False))
    with (P/'plotted-points.csv').open('w',newline='') as f:
        w=csv.DictWriter(f,fieldnames=list(plotted[0]));w.writeheader();w.writerows(plotted)
    (P/'FIGURE_QA.json').write_text(json.dumps(dict(backend='Python matplotlib',descriptive_points=len(plotted),
        effect_points=len(effects),point_values_exactly_equal_source=True,all_text_within_canvas=True,
        categorical_bandwidth_spacing=True,unlimited_is_separate_control=True,editable_svg_pdf_text=True,
        exports=['PDF','SVG','PNG400dpi','TIFF600dpiLZW'],visual_review_pending=True,
        input_sha256={n:hashlib.sha256((DATA/n).read_bytes()).hexdigest() for n in ['bandwidth-descriptive.csv','bandwidth-build-effects.csv']}),indent=2))
    print('Exported both two-panel figures')

if __name__=='__main__':main()
