import unittest
import json
from recover_one import *

class Recovery(unittest.TestCase):
    def setUp(self):
        v='f'*32
        self.spec={'schema':'tl-one-video-recovery-v1','video_id':v,'source_digest':sha(b'TECHLINE-VDOCIPHER-ID-v1\0'+v.encode()),'source_sha256':'1'*64,'source_bytes':10730112,'source_key':'test/original-video-123','base_index_sha256':BASE_PIN}
        self.base=canonical({'schema':'tl-abr-move-index-v1','videos':{f'{i:032x}':f'v-{i:040x}' for i in range(1,355)}})
    def row(self):
        b=canonical(self.spec);return parse_spec(b,sha(b))
    def test_extend(self):
        m=extend_index(self.base,self.row(),sha(self.base));a=strict(m)['videos'];self.assertEqual(len(a),355);self.assertEqual({k:v for k,v in a.items() if k!='f'*32},strict(self.base)['videos'])
    def test_wrong_digest(self):
        self.spec['source_digest']='0'*64
        with self.assertRaises(ValueError):self.row()
    def test_wrong_source_path(self):
        self.spec['source_key']='originals/anything'
        with self.assertRaises(ValueError):self.row()
    def test_wrong_spec_pin(self):
        with self.assertRaises(ValueError):parse_spec(canonical(self.spec),'0'*64)
    def test_wrong_base_pin(self):
        with self.assertRaises(ValueError):extend_index(self.base,self.row(),'0'*64)
    def test_existing_vid(self):
        r=self.row();r['video_id']='0'*31+'1'
        with self.assertRaises(ValueError):extend_index(self.base,r,sha(self.base))
    def test_existing_asset(self):
        r=self.row();r['asset_id']='v-'+'0'*39+'1'
        with self.assertRaises(ValueError):extend_index(self.base,r,sha(self.base))
    def test_duplicate_json(self):
        with self.assertRaises(ValueError):strict(b'{"a":1,"a":2}')
    def test_stage(self):
        class Store:
            def __init__(self):self.d={};self.n=0
            def put_object(self,**kw):
                assert kw['IfNoneMatch']=='*' and kw['Key'] not in self.d
                self.d[kw['Key']]=kw['Body'];self.n+=1
        s=Store();get=lambda c,k,n,missing_ok=False:c.d.get(k)
        data=extend_index(self.base,self.row(),sha(self.base));self.assertEqual(stage_new(s,get,data),sha(data));self.assertEqual(stage_new(s,get,data),sha(data));self.assertEqual(s.n,1)
        s.d[PREFIX+sha(data)+'.json']=b'wrong'
        with self.assertRaises(ValueError):stage_new(s,get,data)
if __name__=='__main__':unittest.main()
