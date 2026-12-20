#!/usr/bin/env python3
"""Omada Certificate Manager v2.5. Internal Omada API; no delete/reboot.
Runs as pi; sudo -n cat reads the Certbot private key. --force is manual.
"""
import argparse
import copy
import hashlib
import io
import os
import re
import json
import logging
import socket
import ssl
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
import requests
from dotenv import dotenv_values

# Configuration is loaded from a private .env file; no installation-specific
# hostnames, API identifiers, or certificate paths are embedded in the code.
ENV = Path(os.environ.get('OMADA_ENV_FILE', str(Path.home() / '.config/omada/.env'))).expanduser()

def configuration():
    if not ENV.is_file():
        raise Failure(f'Configuration file missing: {ENV}')
    if ENV.stat().st_mode & 0o077:
        raise Failure('.env must have permissions 600')
    cfg = dotenv_values(ENV)
    required = ('OMADA_HOST', 'OMADA_OID', 'OMADA_CERT', 'OMADA_KEY', 'OMADA_USER', 'OMADA_PASSWORD')
    missing = [k for k in required if not cfg.get(k)]
    if missing:
        raise Failure('Missing configuration: ' + ', '.join(missing))
    host = cfg['OMADA_HOST'].strip()
    oid = cfg['OMADA_OID'].strip()
    if not re.fullmatch(r'[A-Za-z0-9.-]+', host) or not re.fullmatch(r'[A-Za-z0-9_-]+', oid):
        raise Failure('Invalid OMADA_HOST or OMADA_OID')
    cert = Path(cfg['OMADA_CERT']).expanduser()
    key = Path(cfg['OMADA_KEY']).expanduser()
    if not cert.is_absolute() or not key.is_absolute():
        raise Failure('Certificate and key paths must be absolute')
    return cfg, host, oid, cert, key

PATCH_FIELDS = ('certificate', 'loggingLevel', 'webPort', 'deviceManage', 'firmware')
FILE_FIELDS = ('cerId', 'cerName', 'keyId', 'keyName')
LOG = logging.getLogger('omada-cert')

class Failure(RuntimeError):
    pass

def openssl(*args, data):
    p = subprocess.run(['/usr/bin/openssl', *args], input=data, capture_output=True, timeout=20)
    if p.returncode:
        raise Failure('OpenSSL-validatie mislukt')
    return p.stdout

def expiration(data, fmt='PEM'):
    text = openssl('x509', '-inform', fmt, '-noout', '-enddate', data=data).decode().strip().split('=', 1)[1]
    return datetime.strptime(text, '%b %d %H:%M:%S %Y %Z').replace(tzinfo=timezone.utc)

def local_material(host, cert_path, key_path):
    cert = cert_path.read_bytes()
    p = subprocess.run(['/usr/bin/sudo', '-n', '/usr/bin/cat', str(key_path)], capture_output=True, timeout=15)
    if p.returncode or not p.stdout.startswith(b'-----BEGIN ') or b'PRIVATE KEY-----' not in p.stdout:
        raise Failure('Private key niet leesbaar')
    key = p.stdout
    if openssl('x509', '-pubkey', '-noout', data=cert) != openssl('pkey', '-pubout', data=key):
        raise Failure('Certificaat en private key komen niet overeen')
    check = openssl('x509', '-checkhost', host, '-noout', data=cert).decode()
    if 'does match certificate' not in check or 'does NOT match' in check:
        raise Failure('Certificaat hoort niet bij hostnaam')
    if expiration(cert) <= datetime.now(timezone.utc):
        raise Failure('Lokaal certificaat verlopen')
    return cert, key, hashlib.sha256(openssl('x509', '-outform', 'DER', data=cert)).hexdigest()

def remote(host):
    ctx = ssl.create_default_context()
    with socket.create_connection((host, 443), timeout=10) as sock:
        with ctx.wrap_socket(sock, server_hostname=host) as tls:
            der = tls.getpeercert(binary_form=True)
    return hashlib.sha256(der).hexdigest(), expiration(der, 'DER')

def compare_other(before, after):
    a = {k:v for k,v in before.items() if k != 'certificate'}
    b = {k:v for k,v in after.items() if k != 'certificate'}
    if a != b:
        differences = sorted(k for k in set(a) | set(b) if a.get(k) != b.get(k))
        raise Failure('Overige controllerinstellingen gewijzigd: ' + ', '.join(differences))
    for k in sorted(a):
        LOG.debug('[VERIFY] controller.%s: OK', k)
    LOG.info('OK: Overige controllerinstellingen ongewijzigd')

class API:
    def __init__(self, cfg, base):
        self.base = base
        self.username, self.password = cfg.get('OMADA_USER'), cfg.get('OMADA_PASSWORD')
        if not self.username or not self.password:
            raise Failure('Lokale Omada-credentials ontbreken')
        self.session = requests.Session()
        self.session.verify = True
        self.session.trust_env = False
        self.token = None
    def call(self, method, route, *, payload=None, files=None):
        try:
            r = self.session.request(method, self.base + route,
                params={'token':self.token} if self.token else None,
                headers={'Csrf-Token':self.token} if self.token else None,
                json=payload if files is None else None, files=files,
                timeout=30, allow_redirects=False)
            if r.status_code != 200:
                raise Failure(f'HTTP {r.status_code} bij {method} {route}')
            body = r.json()
        except (requests.RequestException, ValueError) as exc:
            raise Failure(f'API-verbinding mislukt ({type(exc).__name__})') from None
        if body.get('errorCode') != 0:
            raise Failure(f'Omada foutcode {body.get("errorCode")} bij {route}')
        return body.get('result') or {}
    def __enter__(self):
        try:
            self.token = self.call('POST', '/login', payload={'username':self.username,'password':self.password})['token']
            LOG.info('OK: Web API v2 login')
            return self
        except Exception:
            self.session.close()
            raise
    def __exit__(self, typ, value, tb):
        try:
            if self.token:
                self.call('POST', '/logout')
                LOG.info('OK: Logout')
        except Exception:
            LOG.warning('Logout niet bevestigd')
        finally:
            self.session.close()
            self.token = None
    def settings(self):
        return self.call('GET', '/controller/setting')
    def upload(self, route, filename, content, namefield, idfield):
        result = self.call('POST', route, files={
            'file':(filename, io.BytesIO(content), 'application/octet-stream'),
            'data':(None, json.dumps({namefield:filename}))})
        if not isinstance(result.get(idfield), str) or not result[idfield].strip() or result.get(namefield) != filename:
            raise Failure('Ongeldig uploadantwoord')
        LOG.debug('[UPLOAD] %s=%s %s=%s', idfield, result[idfield], namefield, filename)
        return result

def log_cert(stage, cert):
    for k in (*FILE_FIELDS, 'cerType', 'enable'):
        LOG.debug('[%s] certificate.%s=%r', stage, k, cert.get(k))
    LOG.debug('[%s] veldnamen=%s', stage, ','.join(sorted(cert)))

def make_patch(current, cert_result, key_result):
    if any(k not in current for k in PATCH_FIELDS):
        raise Failure('Controllerinstellingen incompleet')
    old = current['certificate']
    if not isinstance(old, dict) or old.get('cerType') != 'PEM':
        raise Failure('Onverwacht certificaatformaat')
    patch = {k:copy.deepcopy(current[k]) for k in PATCH_FIELDS}
    changes = {'cerId':cert_result['cerId'],'cerName':cert_result['cerName'],
               'keyId':key_result['keyId'],'keyName':key_result['keyName']}
    if any(not isinstance(v,str) or not v.strip() for v in changes.values()):
        raise Failure('Ongeldige certificaat-ID of naam')
    patch['certificate'].update(changes)
    patch['certificate']['enable'] = True
    if any(patch[k] != current[k] for k in PATCH_FIELDS if k != 'certificate'):
        raise Failure('Onbedoelde wijziging buiten certificaat')
    if any(patch['certificate'][k] != old[k] for k in old if k not in (*FILE_FIELDS,'enable')):
        raise Failure('Onbedoelde wijziging certificaatveld')
    log_cert('PATCH', patch['certificate'])
    return patch

def verify_after(api, before, patch, expected_hash, host):
    after = api.settings()
    compare_other(before, after)
    actual, expected = after.get('certificate',{}), patch['certificate']
    log_cert('NA PATCH', actual)
    for k in (*FILE_FIELDS,'enable','cerType'):
        LOG.debug('[VERIFY] %s verwacht=%r actueel=%r', k, expected.get(k), actual.get(k))
    for k in ('enable','cerType','cerName','keyName'):
        if actual.get(k) != expected.get(k):
            raise Failure(f'Certificaatveld niet correct: {k}')
    for k in ('cerId','keyId'):
        if not isinstance(actual.get(k),str) or not actual[k].strip():
            raise Failure(f'Certificaat-ID ontbreekt: {k}')
        if actual[k] != expected.get(k):
            LOG.warning('%s is door Omada gewijzigd: verwacht=%s actueel=%s', k, expected.get(k), actual[k])
    for attempt in range(6):
        try:
            observed, _ = remote(host)
            LOG.debug('[VERIFY] HTTPS SHA256 verwacht=%s actueel=%s', expected_hash, observed)
            if observed == expected_hash:
                LOG.info('SUCCESS: HTTPS en controllerinstellingen gecontroleerd')
                return
        except (OSError, ssl.SSLError, Failure):
            LOG.warning('HTTPS-controle poging %d mislukt', attempt+1)
        time.sleep(5)
    raise Failure('HTTPS niet bevestigd; handmatige controle nodig')

def main():
    p = argparse.ArgumentParser(description='Omada Certificate Manager v2.5')
    modes = p.add_mutually_exclusive_group()
    modes.add_argument('--check', action='store_true')
    modes.add_argument('--dry-run', action='store_true')
    p.add_argument('--force', action='store_true')
    p.add_argument('--verbose', action='store_true')
    args = p.parse_args()
    if args.force and (args.check or args.dry_run):
        p.error('--force kan niet samen met --check of --dry-run')
    logging.basicConfig(level=logging.DEBUG if args.verbose else logging.INFO,
        format='%(asctime)s %(levelname)s %(message)s',datefmt='%Y-%m-%d %H:%M:%S',stream=sys.stdout)
    logging.getLogger('urllib3').setLevel(logging.WARNING)
    logging.getLogger('requests').setLevel(logging.WARNING)
    LOG.info('START Omada Certificate Manager v2.5')
    cfg, host, oid, cert_path, key_path = configuration()
    base = f'https://{host}/{oid}/api/v2'
    cert, key, local_hash = local_material(host, cert_path, key_path)
    LOG.info('OK: Certificaat geldig en private key komen overeen')
    old_hash, old_expiry = remote(host)
    same = local_hash == old_hash
    LOG.debug('[CHECK] lokaal SHA256=%s OC200 SHA256=%s',local_hash,old_hash)
    LOG.info('SUCCESS: Certificaten identiek' if same else 'UPDATE NODIG: Certificaten verschillen')
    if args.check:
        LOG.info('EINDE: Alleen controle')
        return 0
    # Even if the fingerprints match, check enable on the controller.
    with API(cfg, base) as api:
        before = api.settings()
        log_cert('VOOR', before.get('certificate',{}))
        if before.get('certificate',{}).get('enable') is not True:
            raise Failure('Certificaatconfiguratie is uitgeschakeld; herstel eerst handmatig')
        if same and not args.force and not args.dry_run:
            LOG.info('EINDE: Geen update nodig')
            return 0
        if not args.force and not args.dry_run and expiration(cert) <= old_expiry:
            raise Failure('Lokaal certificaat is niet nieuwer')
        if args.dry_run:
            current = before
            cert_result = {'cerId':'TEST-CERT-ID','cerName':cert_path.name}
            key_result = {'keyId':'TEST-KEY-ID','keyName':key_path.name}
            LOG.info('DRY RUN: Uploads gesimuleerd')
        else:
            if remote(host)[0] != old_hash or api.settings() != before:
                raise Failure('Controller gewijzigd voor upload')
            cert_result = api.upload('/files/controller/certificate',cert_path.name,cert,'cerName','cerId')
            LOG.info('OK: Certificaat geupload')
            key_result = api.upload('/files/controller/key',key_path.name,key,'keyName','keyId')
            LOG.info('OK: Private key geupload')
            current = api.settings()
            log_cert('NA UPLOAD',current.get('certificate',{}))
            compare_other(before,current)
            actual = current.get('certificate',{})
            expected = {'cerId':cert_result['cerId'],'cerName':cert_result['cerName'],
                        'keyId':key_result['keyId'],'keyName':key_result['keyName']}
            if any(actual.get(k) != v for k,v in expected.items()):
                raise Failure('Upload-ID of naam wijkt af; PATCH gestopt')
            if actual.get('cerType') != 'PEM' or actual.get('enable') is not False:
                raise Failure('Onverwachte certificaatstatus na upload; PATCH gestopt')
            removed = set(before['certificate']) - set(actual)
            added = set(actual) - set(before['certificate'])
            LOG.debug('[VERIFY] verdwenen=%s toegevoegd=%s',sorted(removed),sorted(added))
            if added or removed - {'keyPassword'}:
                raise Failure('Onverwachte certificaatstructuur; PATCH gestopt')
            for k in set(actual) & set(before['certificate']):
                if k not in (*FILE_FIELDS,'enable') and actual[k] != before['certificate'][k]:
                    raise Failure(f'Onverwachte certificaatwijziging: {k}')
            LOG.info('OK: Uploadwijzigingen gecontroleerd')
        patch = make_patch(current,cert_result,key_result)
        LOG.info('OK: PATCH voorbereid met enable=True')
        if args.dry_run:
            LOG.info('EINDE DRY RUN: Geen PATCH of herstart')
            return 0
        if api.settings() != current:
            raise Failure('Instellingen gewijzigd voor PATCH')
        api.call('PATCH','/controller/setting',payload=patch)
        LOG.info('OK: PATCH geaccepteerd')
        verify_after(api,before,patch,local_hash,host)
    LOG.info('EINDE: Succesvol')
    return 0

if __name__ == '__main__':
    try:
        sys.exit(main())
    except (Failure,OSError,ssl.SSLError,subprocess.SubprocessError,KeyError,ValueError) as exc:
        LOG.error('FOUT: %s',exc)
        sys.exit(1)
