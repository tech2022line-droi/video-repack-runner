import copy
import unittest
import build_verified_index as m


def fixture(i):
    a='v-'+f'{i:040x}'; v=f'{i:032x}'; s='1'*64; gen=f'{i:032x}'
    row=dict(asset_id=a,video_id=v,sha256=s,source_bytes=100,object_key='originals/'+a+'/source.mp4')
    p=dict(packager_sha256='2'*64,heights=[360,720],segment_seconds=4,preset='slow',crf=23)
    pd=m.sha(m.canonical({'schema':'tl-abr-profile-v1',**p})); import json
    pid='v-'+m.sha(json.dumps(['TECH-LINE-ABR-PUBLICATION-v2',a,s,pd,gen],separators=(',',':')).encode())[:40]
    content={n:(b'playlist' if n.endswith('m3u8') else b'x'*16) for n in ('index.m3u8','v360.m3u8','v720.m3u8','v360_000.ts','v720_000.ts')}
    files={n:dict(size=len(b),sha256=m.sha(b)) for n,b in content.items()}
    r=dict(schema='tl-abr-move-v1',source_asset_id=a,video_id=v,source_sha256=s,source_bytes=100,publication_asset_id=pid,generation=gen,profile=p,profile_sha256=pd,packager_report_sha256='3'*64,verification_report_sha256='4'*64,activation_authorized=False,files=files,total_bytes=sum(f['size'] for f in files.values()),renditions=[dict(height=h,name='v'+str(h),segments=1) for h in (360,720)],key_row=dict(asset_id=pid,kid='kek-1',version='v1',enabled=0,source_sha256=s,manifest_sha256=files['index.m3u8']['sha256'],iv='5'*24,ciphertext='6'*64))
    return row,r,content

class Reader:
    def __init__(self,fixtures):
        self.data={}
        for row,r,content in fixtures:
            self.data[m.RECEIPTS+row['asset_id']+'.json']=m.canonical(r)
            self.data.update({'abr/'+r['publication_asset_id']+'/'+n:b for n,b in content.items()})
    def read(self,key,limit): return self.data.get(key)
    def list(self,prefix): return {k[len(prefix):]:len(v) for k,v in self.data.items() if k.startswith(prefix)}

class Tests(unittest.TestCase):
    def setUp(self):
        self.f=[fixture(i) for i in range(1,355)]; self.rows=[x[0] for x in self.f]; self.reader=Reader(self.f)
    def test_complete(self):
        report,index=m.audit(self.reader,self.rows); self.assertTrue(report['ready']); self.assertEqual(report['verified'],354); self.assertEqual(len(m.strict(index)['videos']),354); self.assertEqual(report['index_sha256'],m.sha(index))
    def test_catalogue(self):
        raw=m.canonical({'records':self.rows}); self.assertEqual(m.catalogue(raw,m.sha(raw)),self.rows)
        with self.assertRaises(ValueError): m.catalogue(raw,'0'*64)
        rows=copy.deepcopy(self.rows); rows[1]['video_id']=rows[0]['video_id']; raw=m.canonical({'records':rows})
        with self.assertRaises(ValueError): m.catalogue(raw,m.sha(raw))
    def test_missing_receipt(self):
        del self.reader.data[m.RECEIPTS+self.rows[0]['asset_id']+'.json']; report,index=m.audit(self.reader,self.rows); self.assertIsNone(index); self.assertEqual(report['verified'],353)
    def test_bad_receipts(self):
        row,r,_=self.f[0]; key=m.RECEIPTS+row['asset_id']+'.json'
        for field,value in [('video_id','0'*32),('source_sha256','0'*64),('publication_asset_id','v-'+'0'*40),('total_bytes',1),('verification_report_sha256','bad'),('activation_authorized',True)]:
            bad=copy.deepcopy(r); bad[field]=value; self.reader.data[key]=m.canonical(bad); report,index=m.audit(self.reader,self.rows); self.assertIsNone(index,field); self.assertEqual(report['verified'],353,field)
    def test_missing_segment(self):
        del self.reader.data['abr/'+self.f[0][1]['publication_asset_id']+'/v720_000.ts']; self.assertIsNone(m.audit(self.reader,self.rows)[1])
    def test_playlist_corruption(self):
        self.reader.data['abr/'+self.f[0][1]['publication_asset_id']+'/index.m3u8']=b'corrupt!'; self.assertIsNone(m.audit(self.reader,self.rows)[1])
    def test_duplicate_json(self):
        with self.assertRaises(ValueError): m.strict(b'{"a":1,"a":2}')
    def test_wrong_segment_size(self):
        self.reader.data['abr/'+self.f[0][1]['publication_asset_id']+'/v360_000.ts']=b'x'*32; self.assertIsNone(m.audit(self.reader,self.rows)[1])

if __name__=='__main__': unittest.main()
