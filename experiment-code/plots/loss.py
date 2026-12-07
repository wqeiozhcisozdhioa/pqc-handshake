"""Python-only paper-style figures from accepted loss summary tables."""
from pathlib import Path
import csv, hashlib, json, os
DATA=Path(__file__).resolve().parents[2]/'experimental-data'/'loss'
P=Path(os.environ.get('FIGURE_OUTPUT', 'figure-output')).resolve()/'loss'
P.mkdir(parents=True,exist_ok=True)
os.environ['MPLCONFIGDIR']=str(P/'.mplconfig')
import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt
from matplotlib.lines import Line2D
from matplotlib.ticker import NullFormatter, FuncFormatter
import numpy as np

CFGS=['hybrid-mldsa','pure-mldsa','pure-falcon']
COLORS=['#1f77b4','#d62728','#2ca02c']
NAMES=['Hybrid / ML-DSA-65','ML-KEM-768 / ML-DSA-65','ML-KEM-768 / Falcon-512']
PROTOCOLS=['TLS','IKEv2/IPsec'];LOSSES=[0,.1,.5,1,2,5,10]
LABELS=['0','0.1','0.5','1','2','5','10']
ENCODING=[('refc','s','-'),('fullneon','o','--')]
POINTS=[]
plt.rcParams.update({'font.family':'serif','font.serif':['Times New Roman','Times','DejaVu Serif'],
    'font.size':8.5,'axes.labelsize':8.5,'axes.titlesize':9.5,'axes.linewidth':.65,
    'xtick.labelsize':7.5,'ytick.labelsize':7.5,'svg.fonttype':'none','pdf.fonttype':42,'savefig.facecolor':'white'})

def read(name):
    with (DATA/name).open() as f:return list(csv.DictReader(f))

def style(ax,title,xlabel=True):
    ax.set_xticks(range(7),LABELS);ax.set_xlim(-.35,6.35)
    ax.set_title(title,pad=5);ax.tick_params(length=2.5,width=.6,pad=3)
    if xlabel:ax.set_xlabel('Packet loss per direction (%)',labelpad=3)
    ax.grid(True,which='major',color='#d8d8d8',ls=':',lw=.55);ax.set_axisbelow(True)

def legends(fig,y,builds=True):
    cfg=[Line2D([],[],color=c,lw=1.3,label=n) for c,n in zip(COLORS,NAMES)]
    first=fig.legend(handles=cfg,loc='lower center',bbox_to_anchor=(.53,y),ncol=1,
        frameon=False,fontsize=8,handlelength=2,labelspacing=.22)
    result=[first]
    if builds:
        result.append(fig.legend(handles=[Line2D([],[],color='#333',ls='-',marker='s',ms=3.3,mfc='white',label='Ref-C'),
            Line2D([],[],color='#333',ls='--',marker='o',ms=3.3,label='Full-NEON')],loc='lower center',
            bbox_to_anchor=(.53,.008),ncol=2,frameon=False,fontsize=8,handlelength=2.1))
    return result

def export(fig,name,legs):
    fig.canvas.draw();renderer=fig.canvas.get_renderer()
    artists=list(legs)
    for ax in fig.axes:
        artists += [ax.xaxis.label,ax.yaxis.label,ax.title]
        artists += [t for t in ax.get_xticklabels() if ax.get_xlim()[0]<=t.get_position()[0]<=ax.get_xlim()[1]]
        artists += [t for t in ax.get_yticklabels() if ax.get_ylim()[0]<=t.get_position()[1]<=ax.get_ylim()[1]]
    for artist in artists:
        if artist.get_visible():
            assert all(fig.bbox.contains(*p) for p in artist.get_window_extent(renderer).get_points()),(name,str(artist))
    for ext in ['pdf','svg','png','tiff']:
        fig.savefig(P/(name+'.'+ext),dpi=400 if ext=='png' else 600,
            **({'pil_kwargs':{'compression':'tiff_lzw'}} if ext=='tiff' else {}))
    plt.close(fig)

def lines(ax,desc,protocol,metric,figure):
    for cfg,color in zip(CFGS,COLORS):
        for build,marker,ls in ENCODING:
            rows=[desc[protocol,cfg,loss,build] for loss in LOSSES]
            vals=[float(r[metric]) for r in rows]
            line,=ax.plot(range(7),vals,color=color,ls=ls,marker=marker,lw=1.05,ms=3.2,mew=.75,
                mfc='white' if build=='refc' else color)
            assert np.array_equal(line.get_ydata(),vals)
            for loss,v in zip(LOSSES,vals):POINTS.append(dict(figure=figure,protocol=protocol,configuration=cfg,
                build=build,loss_pct=loss,metric=metric,value=v,ci95_low=None,ci95_high=None))

def log_axis(ax,limits):
    ax.set_yscale('log');ax.set_ylim(limits);ax.yaxis.set_minor_formatter(NullFormatter())
    ax.yaxis.set_major_formatter(FuncFormatter(lambda v,p:f'{v:,.0f}' if v>=1 else f'{v:g}'))

def main():
    source=DATA/'loss-descriptive.csv'
    expected='5069a67e2331242864c64bc98feb230eb35a2467125a0db8b36d8a4b55e15155'
    assert hashlib.sha256(source.read_bytes()).hexdigest()==expected
    with source.open() as f:data=list(csv.DictReader(f))
    desc={(r['protocol'],r['configuration'],float(r['loss_pct']),r['build']):r for r in data}
    fig=plt.figure(figsize=(180/25.4,100/25.4))
    for col,protocol in enumerate(PROTOCOLS):
        ax=fig.add_axes([.105 if col==0 else .605,.32,.355,.58])
        lines(ax,desc,protocol,'median_ms','Loss_horizontal')
        limits=(.8,12) if col==0 else (1.8,15000)
        log_axis(ax,limits)
        if col==0:ax.set_yticks([1,2,5,10],['1','2','5','10'])
        assert all(limits[0]<float(r['median_ms'])<limits[1] for r in data if r['protocol']==protocol)
        ax.set_ylabel('Median successful handshake\nlatency (ms)',labelpad=4)
        style(ax,f'({chr(97+col)}) {protocol}')
    export(fig,'Loss_horizontal',legends(fig,.085,True))
    with (P/'plotted-points.csv').open('w',newline='') as f:
        w=csv.DictWriter(f,fieldnames=list(POINTS[0]));w.writeheader();w.writerows(POINTS)
    assert len(POINTS)==84
    (P/'FIGURE_QA.json').write_text(json.dumps(dict(backend='Python matplotlib',source_sha256=expected,
        point_count=84,all_text_within_canvas=True,source_values_exact=True,data_unchanged=True,
        visual_review_pending=True,exports=['PDF','SVG','PNG400dpi','TIFF600dpiLZW']),indent=2))
    print('Two-panel figure exported;84points match original statistics exactly.')

if __name__=='__main__':main()
