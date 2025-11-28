import json
import os
import sys
import zipfile
from cryptography import x509
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.serialization import pkcs12
from cryptography.x509.oid import NameOID
import datetime

# JSON structure:
# {
#   "common_name": "example.com",
#   "organization": "Example Corp",
#   "organizational_unit": "IT Department",
#   "country": "US",
#   "state": "California",
#   "locality": "San Francisco",
#   "email": "user@example.com",
#   "san": "email:example@example.com,dns:www.example.com",
#   "output_filename": "my_certificate",
#   "pkcs12_password": "password",
#   "validity_days": 365
# }

# Validate input data
def validate_data(data):
    required_fields = [
        "common_name", "organization", "organizational_unit", "country",
        "state", "locality", "email", "output_filename", "pkcs12_password", "validity_days"
    ]
    for field in required_fields:
        if field not in data or not data[field]:
            raise ValueError(f"Missing or empty required field: {field}")
    if not isinstance(data["validity_days"], int) or data["validity_days"] <= 0:
        raise ValueError("Validity period must be a positive integer.")

# Generate certificate and return the components
def generate_certificate(data):
    # Extract fields from JSON
    common_name = data["common_name"]
    organization = data["organization"]
    organizational_unit = data["organizational_unit"]
    country = data["country"]
    state = data["state"]
    locality = data["locality"]
    email = data["email"]
    san = data.get("san", "")
    validity_days = data["validity_days"]

    # Generate private key
    private_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=2048,
        backend=default_backend()
    )

    # Define subject and issuer
    subject = issuer = x509.Name([
        x509.NameAttribute(NameOID.COMMON_NAME, common_name),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, organization),
        x509.NameAttribute(NameOID.ORGANIZATIONAL_UNIT_NAME, organizational_unit),
        x509.NameAttribute(NameOID.COUNTRY_NAME, country),
        x509.NameAttribute(NameOID.STATE_OR_PROVINCE_NAME, state),
        x509.NameAttribute(NameOID.LOCALITY_NAME, locality),
        x509.NameAttribute(NameOID.EMAIL_ADDRESS, email)
    ])

    # Build CSR
    csr_builder = x509.CertificateSigningRequestBuilder().subject_name(subject)
    if san:
        san_list = []
        for entry in san.split(","):
            entry_type, entry_value = entry.split(":", 1)
            if entry_type.lower() == "email":
                san_list.append(x509.RFC822Name(entry_value.strip()))
            elif entry_type.lower() == "dns":
                san_list.append(x509.DNSName(entry_value.strip()))
            elif entry_type.lower() == "ip":
                san_list.append(x509.IPAddress(entry_value.strip()))
            elif entry_type.lower() == "uri":
                san_list.append(x509.UniformResourceIdentifier(entry_value.strip()))
        csr_builder = csr_builder.add_extension(
            x509.SubjectAlternativeName(san_list),
            critical=False
        )
    csr = csr_builder.sign(private_key, hashes.SHA256(), default_backend())

    # Build certificate
    current_time = datetime.datetime.now(datetime.timezone.utc)
    cert_builder = x509.CertificateBuilder().subject_name(
        subject
    ).issuer_name(
        issuer
    ).public_key(
        private_key.public_key()
    ).serial_number(
        x509.random_serial_number()
    ).not_valid_before(
        current_time
    ).not_valid_after(
        current_time + datetime.timedelta(days=validity_days)
    )
    if san:
        cert_builder = cert_builder.add_extension(
            x509.SubjectAlternativeName(san_list),
            critical=False
        )
    certificate = cert_builder.sign(private_key, hashes.SHA256(), default_backend())

    return private_key, certificate, csr

# Save certificate components to files and package them into a ZIP archive
def save_certificate(private_key, certificate, csr, data, output_path):
    output_filename = data["output_filename"]
    pkcs12_password = data["pkcs12_password"]
    timestamp = datetime.datetime.now().strftime("_%Y%m%d_%H%M%S")

    # Define output file paths with timestamp
    private_key_path = os.path.join(output_path, f"{output_filename}{timestamp}.key")
    certificate_path = os.path.join(output_path, f"{output_filename}{timestamp}.pem")
    csr_path = os.path.join(output_path, f"{output_filename}{timestamp}_CSR.pem")
    pkcs12_path = os.path.join(output_path, f"{output_filename}{timestamp}.p12")
    zip_path = os.path.join(output_path, f"{output_filename}{timestamp}.zip")

    # Write private key, certificate, and CSR to files
    with open(private_key_path, "wb") as f:
        f.write(private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption()
        ))
    with open(certificate_path, "wb") as f:
        f.write(certificate.public_bytes(serialization.Encoding.PEM))
    with open(csr_path, "wb") as f:
        f.write(csr.public_bytes(serialization.Encoding.PEM))

    # Generate PKCS12 file
    pkcs12_data = pkcs12.serialize_key_and_certificates(
        name=output_filename.encode(),
        key=private_key,
        cert=certificate,
        cas=None,
        encryption_algorithm=serialization.BestAvailableEncryption(pkcs12_password.encode())
    )
    with open(pkcs12_path, "wb") as f:
        f.write(pkcs12_data)

    # Create a ZIP archive containing all the files
    with zipfile.ZipFile(zip_path, 'w') as zipf:
        zipf.write(private_key_path, os.path.basename(private_key_path))
        zipf.write(certificate_path, os.path.basename(certificate_path))
        zipf.write(csr_path, os.path.basename(csr_path))
        zipf.write(pkcs12_path, os.path.basename(pkcs12_path))

    # print("Certificate saved successfully!")
    # print(f"Private Key: {private_key_path}")
    # print(f"Certificate: {certificate_path}")
    # print(f"CSR: {csr_path}")
    # print(f"PKCS12: {pkcs12_path}")
    # print(f"ZIP Archive: {zip_path}")

def run_cert_generation(data, output_path):
    validate_data(data)
    private_key, certificate, csr = generate_certificate(data)
    save_certificate(private_key, certificate, csr, data, output_path)

def get_input_data_and_path():
    print("Please input JSON data for certificate generation (CTRL+D to finish):")
    try:
        input_data = sys.stdin.read()
        data = json.loads(input_data)
    except ValueError as e:
        print(f"Invalid input: {e}")
        sys.exit(1)
    except json.JSONDecodeError:
        print("Invalid JSON format.")
        sys.exit(1)
    output_path = input("Enter the output directory: ").strip()
    if not os.path.isdir(output_path):
        print("Invalid output directory.")
        sys.exit(1)
    return data, output_path

# Main execution
if __name__ == "__main__":
    data, output_path = get_input_data_and_path()
    run_cert_generation(data, output_path)