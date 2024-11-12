import tkinter as tk
from tkinter import filedialog, messagebox
from cryptography import x509
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.exceptions import InvalidSignature
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
from cryptography.x509.base import CertificateSigningRequest

# Create the main window
window = tk.Tk()
window.title("Certificate Signing Tool")

# Function to handle the browser button click and import the file path
def import_file(file_var):
    file_path = filedialog.askopenfilename(title="Import File")
    if file_path:
        file_var.set(file_path)

# Function to load a certificate from a file
def load_certificate(cert_file_path):
    try:
        with open(cert_file_path, "rb") as cert_file:
            cert_data = cert_file.read()
            cert = x509.load_pem_x509_certificate(cert_data, default_backend())
        return cert
    except ValueError as e:
        error_message = str(e)
        if "BEGIN CERTIFICATE" not in cert_data.decode() or "END CERTIFICATE" not in cert_data.decode():
            error_message = "The file is not a valid certificate in PEM format."
        messagebox.showerror("Error", f"Failed to load the certificate: {error_message}")
        return None

# Function to load a private key from a file
def load_private_key(key_path):
    try:
        with open(key_path, "rb") as key_file:
            key = serialization.load_pem_private_key(key_file.read(), password=None, backend=default_backend())
        return key
    except ValueError as e:
        messagebox.showerror("Error", f"Failed to load the private key: {str(e)}")
        return None

# Function to load a Certificate Signing Request (CSR) from a file
def load_csr(csr_path):
    try:
        with open(csr_path, "rb") as csr_file:
            csr = x509.load_pem_x509_csr(csr_file.read(), default_backend())
        return csr
    except ValueError as e:
        messagebox.showerror("Error", f"Failed to load the CSR: {str(e)}")
        return None

# Function to check if the private key matches the certificate
def match_key_and_cert(private_key, certificate):
    try:
        # Encrypt the message "hello world!" using the certificate's public key
        message = b"hello world!"
        ciphertext = certificate.public_key().encrypt(
            message,
            padding.OAEP(
                mgf=padding.MGF1(algorithm=hashes.SHA256()),
                algorithm=hashes.SHA256(),
                label=None,
            ),
        )

        # Decrypt the ciphertext using the private key
        decrypted_message = private_key.decrypt(
            ciphertext,
            padding.OAEP(
                mgf=padding.MGF1(algorithm=hashes.SHA256()),
                algorithm=hashes.SHA256(),
                label=None,
            ),
        )

        # Check if the decrypted message matches the original message
        if decrypted_message == message:
            return True
        else:
            return False
    except Exception as e:
#        messagebox.showerror("Error", f"An error occurred while verifying the certificate and key: {str(e)}")
        return False

# Function to check if a certificate is a CA certificate
def is_ca_certificate(certificate):
    basic_constraints = certificate.extensions.get_extension_for_oid(x509.ExtensionOID.BASIC_CONSTRAINTS)
    return basic_constraints.value.ca

# Function to sign as Intermediate CA Certificate
def sign_intermediate_ca_certificate(csr,ca_cert,ca_key):
    builder = x509.CertificateBuilder().subject_name(csr.subject).issuer_name(ca_cert.subject).public_key(
        csr.public_key()).serial_number(x509.random_serial_number()).not_valid_before(ca_cert.not_valid_before).not_valid_after(
        ca_cert.not_valid_after)

    builder = builder.add_extension(x509.BasicConstraints(ca=True, path_length=1), critical=True)

    signed_cert = builder.sign(private_key=ca_key, algorithm=hashes.SHA256(), backend=default_backend())
    return signed_cert


# Function to sign as Web Server Certificate
def sign_web_server_certificate(csr,ca_cert,ca_key):
    builder = x509.CertificateBuilder().subject_name(csr.subject).issuer_name(ca_cert.subject).public_key(
        csr.public_key()).serial_number(x509.random_serial_number()).not_valid_before(ca_cert.not_valid_before).not_valid_after(
        ca_cert.not_valid_after)

    builder = builder.add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
    builder = builder.add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)

    signed_cert = builder.sign(private_key=ca_key, algorithm=hashes.SHA256(), backend=default_backend())
    return signed_cert


# Function to sign as User or Client Authentication Certificate
def sign_user_certificate(csr,ca_cert,ca_key):
    builder = x509.CertificateBuilder().subject_name(csr.subject).issuer_name(ca_cert.subject).public_key(
        csr.public_key()).serial_number(x509.random_serial_number()).not_valid_before(ca_cert.not_valid_before).not_valid_after(
        ca_cert.not_valid_after)

    builder = builder.add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH]), critical=False)
    builder = builder.add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)

    signed_cert = builder.sign(private_key=ca_key, algorithm=hashes.SHA256(), backend=default_backend())
    return signed_cert


# Function to sign as Code Signing Certificate
def sign_code_signing_certificate(csr,ca_cert,ca_key):
    builder = x509.CertificateBuilder().subject_name(csr.subject).issuer_name(ca_cert.subject).public_key(
        csr.public_key()).serial_number(x509.random_serial_number()).not_valid_before(ca_cert.not_valid_before).not_valid_after(
        ca_cert.not_valid_after)

    builder = builder.add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CODE_SIGNING]), critical=False)
    builder = builder.add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)

    signed_cert = builder.sign(private_key=ca_key, algorithm=hashes.SHA256(), backend=default_backend())
    return signed_cert


# Function to sign as Email Certificate
def sign_email_certificate(csr,ca_cert,ca_key):
    builder = x509.CertificateBuilder().subject_name(csr.subject).issuer_name(ca_cert.subject).public_key(
        csr.public_key()).serial_number(x509.random_serial_number()).not_valid_before(ca_cert.not_valid_before).not_valid_after(
        ca_cert.not_valid_after)

    builder = builder.add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.EMAIL_PROTECTION]), critical=False)
    builder = builder.add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)

    signed_cert = builder.sign(private_key=ca_key, algorithm=hashes.SHA256(), backend=default_backend())
    return signed_cert

# Function to sign as SAML Service Provider
def sign_saml_certificate(csr, ca_cert, ca_key):
    builder = x509.CertificateBuilder().subject_name(csr.subject).issuer_name(ca_cert.subject).public_key(
        csr.public_key()).serial_number(x509.random_serial_number()).not_valid_before(ca_cert.not_valid_before).not_valid_after(
        ca_cert.not_valid_after)
    print(builder)

    # builder = builder.add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH, ExtendedKeyUsageOID.CLIENT_AUTH, ExtendedKeyUsageOID.CODE_SIGNING]), critical=False)
    # print(builder)

    # builder = builder.add_extension(x509.BasicConstraints(ca=False, path_length=None),critical=True)
    # print(builder)
    builder = builder.add_extension(
        x509.BasicConstraints(ca=False, path_length=None),
        critical=True
    ).add_extension(
        x509.KeyUsage(
            digital_signature=True,
            content_commitment=False,
            key_encipherment=True,
            data_encipherment=False,
            key_agreement=False,
            key_cert_sign=False,
            crl_sign=False,
            encipher_only=False,
            decipher_only=False
        ),
        critical=True
    ).add_extension(
        x509.ExtendedKeyUsage([
            ExtendedKeyUsageOID.SERVER_AUTH,
            ExtendedKeyUsageOID.CLIENT_AUTH
        ]),
        critical=False
    )

    signed_cert = builder.sign(private_key=ca_key, algorithm=hashes.SHA256(), backend=default_backend())
    return signed_cert

# Function to save the signed certificate
def save_certificate(cert):
    save_path = filedialog.asksaveasfilename(defaultextension=".pem", filetypes=(("PEM files", "*.pem"), ("All files", "*.*")))
    with open(save_path, "wb") as cert_file:
        cert_file.write(cert.public_bytes(serialization.Encoding.PEM))

# Function to handle the sign button click
def sign_cert():
#    ca_cert = ca_cert_path.get()
#    ca_key = ca_key_path.get()
#    cert_csr = cert_csr_path.get()
    cert_type = selected_cert_type.get()

    # Validate the imported files
    if not all([ca_cert_path.get(), ca_key_path.get(), cert_csr_path.get()]):
        messagebox.showerror("Error", "Please select all required files.")
        return
#    else:
#        print(f"All files inputted\n")

    # Perform CA checking and key matching
    ca_cert = load_certificate(ca_cert_path.get())
    ca_key = load_private_key(ca_key_path.get())
    cert_csr = load_csr(cert_csr_path.get())
    
    if not is_ca_certificate(ca_cert):
        messagebox.showerror("Error", "The imported CA certificate cannot sign other certificates.")
        return
#    else:
#        print(f"CA verified\n")
    if not match_key_and_cert(ca_key, ca_cert):
        messagebox.showerror("Error", "The imported CA private key does not match the CA certificate.")
        return
#    else:
#        print(f"CA key verified\n")
        
    # Generate the signed certificate based on the selected type
    signed_cert = None
    if cert_type == "Intermediate CA Certificate":
        signed_cert = sign_intermediate_ca_certificate(cert_csr, ca_cert, ca_key)
    elif cert_type == "Web Server Certificate":
        signed_cert = sign_web_server_certificate(cert_csr, ca_cert, ca_key)
    elif cert_type == "User Certificate" or cert_type == "Client Authentication Certificate":
        signed_cert = sign_user_certificate(cert_csr, ca_cert, ca_key)
    elif cert_type == "Code Signing Certificate":
        signed_cert = sign_code_signing_certificate(cert_csr, ca_cert, ca_key)
    elif cert_type == "Email Certificate":
        signed_cert = sign_email_certificate(cert_csr, ca_cert, ca_key)
    elif cert_type == "SAML Service Provider":
        signed_cert = sign_saml_certificate(cert_csr, ca_cert, ca_key)
    else:
        messagebox.showerror("Error", "Invalid certificate type selected.")
        return

    # Save the signed certificate to a file
    save_certificate(signed_cert)

    # Inform the user about successful certificate signing
    messagebox.showinfo("Success", "Certificate signing completed.")

#    print(f"Signing Certificate:\nCA Cert: {ca_cert}\nCA Key: {ca_key}\nCert CSR: {cert_csr}\nCert Type: {cert_type}")


# ======GUI code======

# Create the labels and text entry for CA cert path
ca_cert_label = tk.Label(window, text="CA Cert:")
ca_cert_label.grid(row=0, column=0, sticky="w")

ca_cert_path = tk.StringVar()
ca_cert_entry = tk.Entry(window, textvariable=ca_cert_path, state="disabled", width=50)
ca_cert_entry.grid(row=0, column=1, padx=5, pady=5)

ca_cert_button = tk.Button(window, text="Browse", command=lambda: import_file(ca_cert_path))
ca_cert_button.grid(row=0, column=2, padx=5, pady=5)

# Create the labels and text entry for CA key path
ca_key_label = tk.Label(window, text="CA Key:")
ca_key_label.grid(row=1, column=0, sticky="w")

ca_key_path = tk.StringVar()
ca_key_entry = tk.Entry(window, textvariable=ca_key_path, state="disabled", width=50)
ca_key_entry.grid(row=1, column=1, padx=5, pady=5)

ca_key_button = tk.Button(window, text="Browse", command=lambda: import_file(ca_key_path))
ca_key_button.grid(row=1, column=2, padx=5, pady=5)

# Create the labels and text entry for Cert CSR path
cert_csr_label = tk.Label(window, text="Cert CSR:")
cert_csr_label.grid(row=2, column=0, sticky="w")

cert_csr_path = tk.StringVar()
cert_csr_entry = tk.Entry(window, textvariable=cert_csr_path, state="disabled", width=50)
cert_csr_entry.grid(row=2, column=1, padx=5, pady=5)

cert_csr_button = tk.Button(window, text="Browse", command=lambda: import_file(cert_csr_path))
cert_csr_button.grid(row=2, column=2, padx=5, pady=5)

# Create the label and dropdown list for Cert type selection
cert_type_label = tk.Label(window, text="Cert Type:")
cert_type_label.grid(row=3, column=0, sticky="w")

cert_types = [
    "Intermediate CA Certificate",
    "Web Server Certificate",
    "User Certificate",
    "Code Signing Certificate",
    "Email Certificate",
    "SAML Service Provider",
]
selected_cert_type = tk.StringVar(window)
selected_cert_type.set(cert_types[0])

cert_type_dropdown = tk.OptionMenu(window, selected_cert_type, *cert_types)
cert_type_dropdown.grid(row=3, column=1, padx=5, pady=5, sticky="w")

# Create the sign button
sign_button = tk.Button(window, text="Sign Certificate", command=sign_cert)
sign_button.grid(row=4, column=1, padx=5, pady=10)

# Run the GUI main loop
window.mainloop()
