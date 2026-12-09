"""Explicit R2 client matching the successful conversion runner; safe diagnostics."""
import os
import re


def new_client():
    import boto3
    from botocore.config import Config
    account = os.environ['CLOUDFLARE_ACCOUNT_ID'].strip()
    access = os.environ['AWS_ACCESS_KEY_ID'].strip()
    secret = os.environ['AWS_SECRET_ACCESS_KEY'].strip()
    if not re.fullmatch(r'[0-9a-fA-F]{32}', account) or not access or not secret:
        raise ValueError('invalid R2 configuration')
    return boto3.client('s3', endpoint_url='https://' + account + '.r2.cloudflarestorage.com', region_name='auto',
                        aws_access_key_id=access, aws_secret_access_key=secret,
                        config=Config(signature_version='s3v4', s3={'addressing_style': 'path'},
                                      retries={'total_max_attempts': 5, 'mode': 'standard'},
                                      connect_timeout=15, read_timeout=300,
                                      request_checksum_calculation='when_required',
                                      response_checksum_validation='when_required'))


# Never print provider messages, endpoint, object paths, keys or request headers.
KNOWN_CODES = frozenset(('AccessDenied', 'InvalidAccessKeyId', 'SignatureDoesNotMatch',
                        'InvalidArgument', 'InvalidRequest', 'NoSuchBucket', 'NoSuchKey',
                        'NotFound', '404', '403', '400', '412', 'PreconditionFailed',
                        'SlowDown', 'ServiceUnavailable', 'InternalError', 'RequestTimeout',
                        'ExpiredToken', 'InvalidToken', 'AuthorizationHeaderMalformed'))
KNOWN_OPS = frozenset(('GetObject', 'ListObjectsV2', 'PutObject', 'HeadObject'))


def safe_error(exc):
    from botocore.exceptions import ClientError, BotoCoreError
    if isinstance(exc, ClientError):
        code = str(exc.response.get('Error', {}).get('Code', ''))
        op = exc.operation_name
        status = exc.response.get('ResponseMetadata', {}).get('HTTPStatusCode')
        return {'type': 'ClientError', 'code': code if code in KNOWN_CODES else 'Other',
                'operation': op if op in KNOWN_OPS else 'Other',
                'http': status if type(status) is int and 100 <= status <= 599 else None}
    if isinstance(exc, BotoCoreError):
        return {'type': 'BotoCoreError'}
    if isinstance(exc, ValueError):
        return {'type': 'ValidationError'}
    return {'type': 'OtherError'}
