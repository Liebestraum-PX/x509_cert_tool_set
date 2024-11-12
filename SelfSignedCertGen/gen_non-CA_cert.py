from cryptography import x509
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives import serialization
from cryptography.x509.oid import NameOID
import datetime

def generate_certificate():
    # User input for certificate details
    common_name = input("Common Name (e.g., example.com): ")
    organization = input("Organization Name: ")
    organizational_unit = input("Organizational Unit: ")
    country = input("Country Name (2 letter code): ")
    state = input("State or Province Name: ")
    locality = input("Locality Name: ")
    email = input("Email Address: ")

    # Generate a private key
    private_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=2048,
        backend=default_backend()
    )

    # Create a certificate signing request (CSR)
    subject = issuer = x509.Name([
        x509.NameAttribute(NameOID.COMMON_NAME, common_name),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, organization),
        x509.NameAttribute(NameOID.ORGANIZATIONAL_UNIT_NAME, organizational_unit),
        x509.NameAttribute(NameOID.COUNTRY_NAME, country),
        x509.NameAttribute(NameOID.STATE_OR_PROVINCE_NAME, state),
        x509.NameAttribute(NameOID.LOCALITY_NAME, locality),
        x509.NameAttribute(NameOID.EMAIL_ADDRESS, email)
    ])
    csr = x509.CertificateSigningRequestBuilder().subject_name(
        subject
    ).sign(private_key, hashes.SHA256(), default_backend())

    # Create a self-signed certificate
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
        datetime.datetime.utcnow() + datetime.timedelta(days=365)
    ).sign(private_key, hashes.SHA256(), default_backend())

    # Export the private key, public key, CSR, and certificate to strings
    private_key_data = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption()
    ).decode("utf-8")

    public_key_data = certificate.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    ).decode("utf-8")

    csr_data = csr.public_bytes(serialization.Encoding.PEM).decode("utf-8")

    certificate_data = certificate.public_bytes(serialization.Encoding.PEM).decode("utf-8")

    # Generate the HTML content
    html_content = f"""
    <html>
    <head>
        <title>SSL/TLS Certificate Information</title>
    </head>
    <body>
        <h1>SSL/TLS Certificate Information</h1>
        <h2>Private Key</h2>
        <pre>{private_key_data}</pre>
        <h2>Public Key</h2>
        <pre>{public_key_data}</pre>
        <h2>Certificate Signing Request (CSR)</h2>
        <pre>{csr_data}</pre>
        <h2>SSL/TLS Certificate</h2>
        <pre>{certificate_data}</pre>
    </body>
    </html>
    """

    #Save the HTML content to a file
    with open("certificate.html", "w") as file:
        file.write(html_content)

    print("Certificate generated successfully!")

# Generate the SSL/TLS certificate and HTML file
generate_certificate()
