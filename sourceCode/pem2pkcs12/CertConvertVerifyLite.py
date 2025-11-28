import argparse
import json
import os
import datetime
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.serialization.pkcs12 import load_key_and_certificates, serialize_key_and_certificates
from cryptography import x509

def verify_certificate_and_key(private_key_path, certificate_path):
    try:
        with open(private_key_path, "rb") as private_key_file:
            private_key_data = private_key_file.read()
            private_key = serialization.load_pem_private_key(private_key_data, password=None)
        with open(certificate_path, "rb") as certificate_file:
            certificate_data = certificate_file.read()
            certificate = x509.load_pem_x509_certificate(certificate_data)
        test_message = b"Hello World"
        signature = private_key.sign(
            test_message,
            padding.PKCS1v15(),
            hashes.SHA256()
        )
        public_key = certificate.public_key()
        public_key.verify(
            signature,
            test_message,
            padding.PKCS1v15(),
            hashes.SHA256()
        )
        print(json.dumps({"result": True, "msg": "Certificate and private key match!"}))
    except Exception as e:
        print(json.dumps({"result": False, "msg": f"Verification failed: {str(e)}"}))

def export_certificate(private_key_path, certificate_path, password, output_path):
    try:
        # 自动加时间戳
        base, ext = os.path.splitext(output_path)
        timestamp = datetime.datetime.now().strftime("_%Y%m%d_%H%M%S")
        output_path_ts = base + timestamp + ext
        with open(private_key_path, "rb") as private_key_file:
            private_key_data = private_key_file.read()
            private_key = serialization.load_pem_private_key(private_key_data, password=None)
        with open(certificate_path, "rb") as certificate_file:
            certificate_data = certificate_file.read()
            certificate = x509.load_pem_x509_certificate(certificate_data)
        p12_data = serialize_key_and_certificates(
            name=None,
            key=private_key,
            cert=certificate,
            cas=None,
            encryption_algorithm=serialization.BestAvailableEncryption(password.encode())
        )
        with open(output_path_ts, "wb") as p12_file:
            p12_file.write(p12_data)
        print(json.dumps({"result": True, "msg": "Certificate exported successfully!", "output": output_path_ts}))
    except Exception as e:
        print(json.dumps({"result": False, "msg": f"Failed to export certificate: {str(e)}"}))

def read_certificate_info(pkcs12_path, pkcs12_password):
    try:
        with open(pkcs12_path, "rb") as pkcs12_file:
            pkcs12_data = pkcs12_file.read()
            private_key, certificate, additional_certificates = load_key_and_certificates(
                pkcs12_data, password=pkcs12_password.encode())
        info = {
            "subject": str(certificate.subject),
            "issuer": str(certificate.issuer),
            "serial_number": str(certificate.serial_number),
            "version": str(certificate.version.name),
            "not_valid_before": str(certificate.not_valid_before),
            "not_valid_after": str(certificate.not_valid_after)
        }
        print(json.dumps({"result": True, "info": info}))
    except Exception as e:
        print(json.dumps({"result": False, "msg": f"Failed to read certificate info: {str(e)}"}))

def export_pem_certificate(pkcs12_path, pkcs12_password, out_key, out_cert):
    try:
        # 自动加时间戳
        base_key, ext_key = os.path.splitext(out_key)
        base_cert, ext_cert = os.path.splitext(out_cert)
        timestamp = datetime.datetime.now().strftime("_%Y%m%d_%H%M%S")
        out_key_ts = base_key + timestamp + ext_key
        out_cert_ts = base_cert + timestamp + ext_cert
        with open(pkcs12_path, "rb") as pkcs12_file:
            pkcs12_data = pkcs12_file.read()
            private_key, certificate, additional_certificates = load_key_and_certificates(
                pkcs12_data, password=pkcs12_password.encode())
        with open(out_key_ts, "wb") as key_file:
            key_file.write(private_key.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.TraditionalOpenSSL,
                encryption_algorithm=serialization.NoEncryption()
            ))
        with open(out_cert_ts, "wb") as cert_file:
            cert_file.write(certificate.public_bytes(serialization.Encoding.PEM))
        print(json.dumps({"result": True, "msg": "PEM exported", "key": out_key_ts, "cert": out_cert_ts}))
    except Exception as e:
        print(json.dumps({"result": False, "msg": f"Failed to export PEM: {str(e)}"}))

def main():
    parser = argparse.ArgumentParser(description="Cert Lite Tool (CLI)")
    parser.add_argument('--mode', required=True, choices=['verify', 'pem2p12', 'p12info', 'p12topem'], help='Function mode')
    parser.add_argument('--key', help='Private key file (PEM)')
    parser.add_argument('--cert', help='Certificate file (PEM)')
    parser.add_argument('--password', help='Password for PKCS#12 or export')
    parser.add_argument('--confirm', help='Confirm password for export (pem2p12)')
    parser.add_argument('--p12', help='PKCS#12 file')
    parser.add_argument('--out', help='Output file (for pem2p12 or p12topem)')
    parser.add_argument('--out-key', help='Output PEM key file (for p12topem)')
    parser.add_argument('--out-cert', help='Output PEM cert file (for p12topem)')
    args = parser.parse_args()

    if args.mode == 'verify':
        verify_certificate_and_key(args.key, args.cert)
    elif args.mode == 'pem2p12':
        if args.password != args.confirm:
            print(json.dumps({"result": False, "msg": "Passwords do not match!"}))
            return
        export_certificate(args.key, args.cert, args.password, args.out)
    elif args.mode == 'p12info':
        read_certificate_info(args.p12, args.password)
    elif args.mode == 'p12topem':
        export_pem_certificate(args.p12, args.password, args.out_key, args.out_cert)
    else:
        print(json.dumps({"result": False, "msg": "Unknown mode"}))

if __name__ == "__main__":
    main()
