"""SEC-048 strict, offline packager/Worker playlist contract; no network."""
import re, math
# Stage 2 parity with abr-gateway.mjs rewritePlaylist (shared corpus: stage2/playlist-parity-corpus.json):
# ASCII-only digits (Python \d also matches e.g. Arabic-Indic digits, JS \d does not); split only on LF/CRLF
# (str.splitlines also splits on \x0b \x0c \x1c-\x1e \x85    ); strip only trailing CR/LF (rstrip/trimEnd
# differ on Unicode spaces); a UTF-8 BOM is kept and rejected; 256 KiB bound; JS safe-integer numeric bound.
A = re.ASCII
STREAM = re.compile(r'#EXT-X-STREAM-INF:BANDWIDTH=(\d+),AVERAGE-BANDWIDTH=(\d+),RESOLUTION=(\d+)x(\d+),FRAME-RATE=(\d+\.\d+),CODECS="avc1\.[0-9A-Fa-f]{6},mp4a\.40\.2"', A)
KEY = re.compile(r'#EXT-X-KEY:METHOD=AES-128,URI="([^"]+)",IV=0x([0-9a-f]{32})', A)
INF = re.compile(r'#EXTINF:(\d+(?:\.\d+)?),', A)
MAX_PLAYLIST = 262144
SAFE = 2**53 - 1

def lines(raw):
    if len(raw) > MAX_PLAYLIST: raise ValueError('playlist size')
    text=raw.decode('utf-8')
    if re.search(r'\r(?!\n)',text): raise ValueError('playlist line endings')
    return re.split(r'\r?\n', re.sub(r'[\r\n]+\Z', '', text))

def master(raw):
    ls=lines(raw)
    if ls[:3]!=['#EXTM3U','#EXT-X-VERSION:3','#EXT-X-INDEPENDENT-SEGMENTS'] or (len(ls)-3)%2: raise ValueError('master header')
    names=[]
    for i in range(3,len(ls),2):
        m=STREAM.fullmatch(ls[i]); n=re.fullmatch(r'v([1-9][0-9]{2,3})\.m3u8',ls[i+1])
        if not m or not n or int(n[1])!=int(m[4]) or any(not 0<int(m[k])<=SAFE for k in (1,2,3,4)) or not 0<float(m[5])<=1000 or int(m[1])<int(m[2]): raise ValueError('master rendition')
        names.append(ls[i+1])
    if not 2<=len(names)<=8 or len(set(names))!=len(names): raise ValueError('ABR requires distinct renditions')
    return names

def variant(raw,name,uri):
    ls=lines(raw)
    if not ls or ls[0]!='#EXTM3U' or ls[-1]!='#EXT-X-ENDLIST': raise ValueError('variant header')
    tags={}; out=[]; pos=1
    while pos<len(ls)-1 and not ls[pos].startswith('#EXT-X-KEY:'):
        l=ls[pos]; m=re.fullmatch(r'(#EXT-X-(?:VERSION|TARGETDURATION|MEDIA-SEQUENCE)):(\d+)',l,A)
        tag=m[1] if m else l
        if tag in tags or (not m and tag not in ('#EXT-X-PLAYLIST-TYPE:VOD','#EXT-X-INDEPENDENT-SEGMENTS')): raise ValueError('variant tag')
        tags[tag]=int(m[2]) if m else True; pos+=1
    target=tags.get('#EXT-X-TARGETDURATION',0)
    if not 3<=tags.get('#EXT-X-VERSION',0)<=7 or not 1<=target<=86400 or tags.get('#EXT-X-MEDIA-SEQUENCE')!=0 or not tags.get('#EXT-X-PLAYLIST-TYPE:VOD'): raise ValueError('variant metadata')
    while pos<len(ls)-1:
        if pos+2>=len(ls)-1: raise ValueError('incomplete segment')
        k=KEY.fullmatch(ls[pos]); d=INF.fullmatch(ls[pos+1]); n=ls[pos+2]
        if not k or k[1]!=uri or not d or n!=f'{name[:-5]}_{len(out):03}.ts': raise ValueError('segment grammar')
        iv=bytes.fromhex(k[2]); duration=float(d[1])
        if int.from_bytes(iv,'big')<2000 or not math.isfinite(duration) or duration<=0 or math.floor(duration+0.5)>target: raise ValueError('segment timing/IV')
        out.append((n,iv,duration)); pos+=3
    if not 1<=len(out)<=2000 or len({iv for _,iv,_ in out})!=len(out): raise ValueError('variant count/IV')
    return out
