import os
import unittest
from unittest.mock import patch
from botocore.exceptions import ClientError, EndpointConnectionError
from r2_index_client import new_client, safe_error


class Tests(unittest.TestCase):
    def test_explicit_config_matches_runner(self):
        env = {'CLOUDFLARE_ACCOUNT_ID': '  ' + 'a'*32 + '\n',
               'AWS_ACCESS_KEY_ID': ' fake-access\n', 'AWS_SECRET_ACCESS_KEY': ' fake-secret\n',
               'AWS_SESSION_TOKEN': 'unrelated-token'}
        with patch.dict(os.environ, env, clear=True), patch('boto3.client') as client:
            new_client()
            args, kw = client.call_args
            self.assertEqual(args, ('s3',))
            self.assertEqual(kw['endpoint_url'], 'https://'+'a'*32+'.r2.cloudflarestorage.com')
            self.assertEqual(kw['region_name'], 'auto')
            self.assertEqual(kw['aws_access_key_id'], 'fake-access')
            self.assertEqual(kw['aws_secret_access_key'], 'fake-secret')
            self.assertNotIn('aws_session_token', kw)
            c = kw['config']
            self.assertEqual(c.signature_version, 's3v4')
            self.assertEqual(c.s3, {'addressing_style': 'path'})
            self.assertEqual(c.retries, {'total_max_attempts': 5, 'mode': 'standard'})
            self.assertEqual(c.read_timeout, 300)
            self.assertEqual(c.request_checksum_calculation, 'when_required')
            self.assertEqual(c.response_checksum_validation, 'when_required')

    def test_invalid_config(self):
        for account, access, secret in [('bad','a','s'), ('a'*32,' ','s'), ('a'*32,'a',' ')]:
            with patch.dict(os.environ, {'CLOUDFLARE_ACCOUNT_ID': account, 'AWS_ACCESS_KEY_ID': access, 'AWS_SECRET_ACCESS_KEY': secret}, clear=True), patch('boto3.client') as client:
                with self.assertRaises(ValueError): new_client()
                client.assert_not_called()

    def test_known_error(self):
        e = ClientError({'Error': {'Code': 'SignatureDoesNotMatch', 'Message': 'secret endpoint'}, 'ResponseMetadata': {'HTTPStatusCode': 403}}, 'GetObject')
        self.assertEqual(safe_error(e), {'type':'ClientError','code':'SignatureDoesNotMatch','operation':'GetObject','http':403})

    def test_unknown_values_never_leak(self):
        e = ClientError({'Error': {'Code': 'PRIVATE_KEY', 'Message': 'SECRET'}, 'ResponseMetadata': {'HTTPStatusCode': 'SECRET'}}, 'PRIVATE_PATH')
        self.assertEqual(safe_error(e), {'type':'ClientError','code':'Other','operation':'Other','http':None})

    def test_transport_and_validation(self):
        self.assertEqual(safe_error(EndpointConnectionError(endpoint_url='https://private.example')), {'type':'BotoCoreError'})
        self.assertEqual(safe_error(ValueError('private')), {'type':'ValidationError'})
        self.assertEqual(safe_error(RuntimeError('private')), {'type':'OtherError'})


if __name__ == '__main__': unittest.main(verbosity=2)
