import datetime
import re
import os
from cryptography import x509
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

# Validate country name input
def validate_country_name(country_name):
    pattern = r"^[A-Za-z]{2}$"
    return re.match(pattern, country_name)

# Validate key size input
def validate_key_size(key_size):
    return key_size == 2048 or key_size == 4096

# Validate file name input
def validate_file_name(filename):
    forbidden_chars = r'[<>:"/\\|?*]'
    return not re.search(forbidden_chars, filename)

# Prompt user for input with default values
def prompt_with_default(prompt, default):
    user_input = input(f"{prompt} [{default}]: ")
    if user_input.strip() == "":
        return default
    return user_input

# Generate a private key
def generate_private_key(key_size):
    return rsa.generate_private_key(
        public_exponent=65537,
        key_size=key_size,
        backend=default_backend()
    )

# Create a self-signed CA certificate
def generate_certificate(private_key, subject, validity_days):
    issuer = subject

    basic_constraints = x509.BasicConstraints(ca=True, path_length=None)
    certificate = x509.CertificateBuilder().subject_name(
        subject
    ).issuer_name(
        issuer
    ).public_key(
        private_key.public_key()
    ).serial_number(
        x509.random_serial_number()
    ).not_valid_before(
        datetime.datetime.utcnow()
    ).not_valid_after(
        datetime.datetime.utcnow() + datetime.timedelta(days=validity_days)
    ).add_extension(
        basic_constraints,
        critical=True
    ).sign(private_key, hashes.SHA256(), default_backend())

    return certificate

# Save private key and certificate to files
def save_to_files(private_key, certificate, export_prefix):
    private_key_filename = f"{export_prefix}_private.key"
    certificate_filename = f"{export_prefix}_certificate.pem"

    # Save private key to file
    with open(private_key_filename, "wb") as f:
        f.write(private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption()
        ))

    # Save certificate to file
    with open(certificate_filename, "wb") as f:
        f.write(certificate.public_bytes(serialization.Encoding.PEM))

    print(f"CA private key saved to {private_key_filename}")
    print(f"CA certificate saved to {certificate_filename}")
    return True

# Prompt user for certificate subject information
def prompt_subject_info():
    country = prompt_with_default("Enter the country name (e.g., US)", "CN")
    state = prompt_with_default("Enter the state or province name", "LN")
    locality = prompt_with_default("Enter the locality or city name", "DL")
    organization = ""
    organizational_unit = ""
    common_name = ""

    # Prompt for organization name and check input
    while not organization:
        organization = input("Enter the organization name: ")
        if not organization:
            print("Invalid organization name. Please provide a value.")

    # Prompt for organizational unit name and check input
    while not organizational_unit:
        organizational_unit = input("Enter the organizational unit name: ")
        if not organizational_unit:
            print("Invalid organizational unit name. Please provide a value.")

    # Prompt for common name and check input
    while not common_name:
        common_name = input("Enter the common name: ")
        if not common_name:
            print("Invalid common name. Please provide a value.")

    return country, state, locality, organization, organizational_unit, common_name

# Prompt user for certificate validity period
def prompt_validity_period():
    validity_days = input("Enter the validity period in days [3650]: ")
    if validity_days.strip() == "":
        validity_days = 3650
    else:
        validity_days = int(validity_days)
    return validity_days

# Prompt user for the key size
def prompt_key_size():
    key_size = input("Enter the key size (2048 or 4096) [4096]: ")
    if key_size.strip() == "":
        key_size = 4096
    else:
        key_size = int(key_size)
    return key_size

# Prompt user for the export file prefix
def prompt_export_prefix():
    export_prefix = input("Enter the export file prefix [CA]: ")
    if export_prefix.strip() == "":
        export_prefix = "CA"
    return export_prefix

# Main function to generate CA certificate
def generate_ca_certificate():
    print("--- Generate CA Certificate ---")

    key_size = prompt_key_size()
    country, state, locality, organization, organizational_unit, common_name = prompt_subject_info()
    validity_days = prompt_validity_period()
    export_prefix = prompt_export_prefix()

    # Validate inputs
    if not validate_country_name(country):
        print("Invalid country name. Please provide a two-character country code.")
        return
    if not validate_key_size(key_size):
        print("Invalid key size. Please choose either 2048 or 4096.")
        return

    # Generate private key
    private_key = generate_private_key(key_size)

    # Create certificate subject
    subject = x509.Name([
        x509.NameAttribute(NameOID.COUNTRY_NAME, country),
        x509.NameAttribute(NameOID.STATE_OR_PROVINCE_NAME, state),
        x509.NameAttribute(NameOID.LOCALITY_NAME, locality),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, organization),
        x509.NameAttribute(NameOID.ORGANIZATIONAL_UNIT_NAME, organizational_unit),
        x509.NameAttribute(NameOID.COMMON_NAME, common_name),
    ])

    # Generate certificate
    certificate = generate_certificate(private_key, subject, validity_days)

    # Save private key and certificate to files
    save_to_files(private_key, certificate, export_prefix)

# Run the main function
generate_ca_certificate()
