"""Prepare a private LAN TLS identity without changing Windows certificate trust."""
from pathlib import Path
import argparse,ipaddress,json,os,sys
from datetime import datetime,timedelta,timezone
from cryptography import x509
from cryptography.hazmat.primitives import hashes,serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID,ExtendedKeyUsageOID
PROJECT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(PROJECT/'agent/src'))
from azee_agent.core import private,reject_links


def prepare(host,port=8766,prefix=24,rotate=False):
    ip=ipaddress.IPv4Address(host)
    if not any(ip in ipaddress.ip_network(n) for n in ('10.0.0.0/8','172.16.0.0/12','192.168.0.0/16')):raise ValueError('Choose an RFC1918 local-network IPv4 address')
    if not 1024<=port<=65535 or not 8<=prefix<=30:raise ValueError('Invalid port or subnet')
    folder=reject_links(PROJECT/'.local/lan-tls');folder.mkdir(parents=True,exist_ok=True);private(folder,directory=True)
    ca_path=folder/'ca.pem';key_path=folder/'server-key.pem';cert_path=folder/'server.pem'
    now=datetime.now(timezone.utc)
    if rotate:
        import shutil
        backup=folder/('previous-'+now.strftime('%Y%m%d-%H%M%S'))
        backup.mkdir();private(backup,directory=True)
        for existing in (ca_path,key_path,cert_path,folder/'ca-key.pem'):
            if existing.is_file():
                destination=backup/existing.name;shutil.copyfile(existing,destination);private(destination)
    if not rotate and (ca_path.exists() or key_path.exists() or cert_path.exists()):
        if not all(p.is_file() for p in (ca_path,key_path,cert_path)):raise ValueError('Incomplete LAN TLS identity; existing files preserved')
        cert=x509.load_pem_x509_certificate(cert_path.read_bytes())
        if ip not in cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value.get_values_for_type(x509.IPAddress) or cert.not_valid_after_utc<=now+timedelta(days=1):raise ValueError('Existing LAN certificate does not cover this address or expires soon; explicit certificate rotation is required')
    else:
        ca_key=ec.generate_private_key(ec.SECP256R1());server_key=ec.generate_private_key(ec.SECP256R1())
        ca_name=x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,'Azee-DLP local agent CA')])
        ca=(x509.CertificateBuilder().subject_name(ca_name).issuer_name(ca_name).public_key(ca_key.public_key()).serial_number(x509.random_serial_number()).not_valid_before(now-timedelta(minutes=5)).not_valid_after(now+timedelta(days=365)).add_extension(x509.BasicConstraints(ca=True,path_length=0),critical=True).add_extension(x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key()),critical=False).add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()),critical=False).add_extension(x509.KeyUsage(digital_signature=True,content_commitment=False,key_encipherment=False,data_encipherment=False,key_agreement=False,key_cert_sign=True,crl_sign=True,encipher_only=None,decipher_only=None),critical=True).sign(ca_key,hashes.SHA256()))
        name=x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,str(ip))])
        dns=os.environ.get('COMPUTERNAME','localhost')
        cert=(x509.CertificateBuilder().subject_name(name).issuer_name(ca_name).public_key(server_key.public_key()).serial_number(x509.random_serial_number()).not_valid_before(now-timedelta(minutes=5)).not_valid_after(now+timedelta(days=90)).add_extension(x509.BasicConstraints(ca=False,path_length=None),critical=True).add_extension(x509.SubjectKeyIdentifier.from_public_key(server_key.public_key()),critical=False).add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()),critical=False).add_extension(x509.KeyUsage(digital_signature=True,content_commitment=False,key_encipherment=False,data_encipherment=False,key_agreement=False,key_cert_sign=False,crl_sign=False,encipher_only=None,decipher_only=None),critical=True).add_extension(x509.SubjectAlternativeName([x509.IPAddress(ip),x509.IPAddress(ipaddress.ip_address('127.0.0.1')),x509.DNSName('localhost'),x509.DNSName(dns)]),critical=False).add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]),critical=False).sign(ca_key,hashes.SHA256()))
        for path,data in ((ca_path,ca.public_bytes(serialization.Encoding.PEM)),(cert_path,cert.public_bytes(serialization.Encoding.PEM)),(key_path,server_key.private_bytes(serialization.Encoding.PEM,serialization.PrivateFormat.PKCS8,serialization.NoEncryption()))):
            with path.open('wb' if rotate else 'xb') as stream:stream.write(data)
            private(path)
        # Keep the signing key private for deliberate future certificate rotation.
        signing=folder/'ca-key.pem'
        with signing.open('wb' if rotate else 'xb') as stream:stream.write(ca_key.private_bytes(serialization.Encoding.PEM,serialization.PrivateFormat.PKCS8,serialization.NoEncryption()))
        private(signing)
    config={'schema_version':1,'host':str(ip),'port':port,'server_url':f'https://{ip}:{port}','ca_certificate':str(ca_path),'ssl_certfile':str(cert_path),'ssl_keyfile':str(key_path),'subnet':str(ipaddress.ip_network(f'{ip}/{prefix}',strict=False))}
    target=PROJECT/'.local/lan-agent.json';target.write_text(json.dumps(config,indent=2),encoding='utf-8');private(target)
    ca=x509.load_pem_x509_certificate(ca_path.read_bytes())
    print(json.dumps({'server_url':config['server_url'],'subnet':config['subnet'],'ca_sha256':ca.fingerprint(hashes.SHA256()).hex(),'configuration':str(target),'windows_trust_store_changed':False}))

if __name__=='__main__':
    parser=argparse.ArgumentParser();parser.add_argument('--host',required=True);parser.add_argument('--port',type=int,default=8766);parser.add_argument('--prefix',type=int,default=24)
    parser.add_argument('--rotate',action='store_true');args=parser.parse_args();prepare(args.host,args.port,args.prefix,args.rotate)
