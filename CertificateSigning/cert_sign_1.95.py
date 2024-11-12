import tkinter as tk
from tkinter import filedialog, messagebox, Toplevel
from tkinter.scrolledtext import ScrolledText
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.backends import default_backend
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
from cryptography.exceptions import InvalidSignature
from datetime import datetime, timedelta, timezone

# Create the main window
window = tk.Tk()
window.title("Certificate Signing Tool")

# Function to handle the browser button click and import the file path
def import_file(file_var, file_type):
    file_path = filedialog.askopenfilename(title=f"Import {file_type}")
    if file_path:
        if file_type == "CA Certificate":
            cert = load_certificate(file_path)
            if cert:
                display_info(file_path, cert, file_var, "Certificate")
        elif file_type == "CSR":
            csr = load_csr(file_path)
            if csr:
                display_info(file_path, csr, file_var, "CSR")
        elif file_type == "CA Key":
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

# Function to load a CSR from a file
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

# Helper function to format X.509 name attributes
def format_name(name):
    attributes = []
    for attribute in name:
        attributes.append(f"    {attribute.oid._name}: {attribute.value}")
    return "\n".join(attributes)

# Helper function to format public key info
def format_public_key(public_key):
    public_numbers = public_key.public_numbers()
    algorithm = "RSA Encryption" if isinstance(public_key, rsa.RSAPublicKey) else "Unknown"
    return f"""
    Algorithm: {algorithm}
    Parameters: None
    Public Key: 256 bytes: {public_key.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo).hex()[:64]}...
    Exponent: {public_numbers.e}
    Key Size: {public_key.key_size} bits
"""

# Helper function to format signature
def format_signature(signature):
    return f"Signature: {len(signature)} bytes : {signature.hex()[:64]}..."

# Helper function to format SAN information
def format_san(san):
    names = []
    for name in san:
        if isinstance(name, x509.DNSName):
            names.append(f"    DNS: {name.value}")
        elif isinstance(name, x509.IPAddress):
            names.append(f"    IP: {name.value}")
        elif isinstance(name, x509.DirectoryName):
            names.append(f"    DirName: {name.value}")
        elif isinstance(name, x509.UniformResourceIdentifier):
            names.append(f"    URI: {name.value}")
        elif isinstance(name, x509.RFC822Name):
            names.append(f"    Email: {name.value}")
    return "\n".join(names)

# Function to display certificate or CSR information
def display_info(file_path, obj, file_var, obj_type):
    info_window = Toplevel(window)
    info_window.title(f"{obj_type} Information")

    # Display the detailed information in a scrolled text widget
    text_area = ScrolledText(info_window, wrap=tk.WORD, width=80, height=20)
    text_area.grid(row=0, column=0, columnspan=2, padx=10, pady=10)

    # Check for SAN extension
    san_info = ""
    try:
        san = obj.extensions.get_extension_for_oid(x509.ExtensionOID.SUBJECT_ALTERNATIVE_NAME).value
        san_info = f"\nSubject Alternative Name (SAN):\n{format_san(san)}"
    except x509.ExtensionNotFound:
        pass

    if obj_type == "Certificate":
        info_text = f"""
{obj.subject.get_attributes_for_oid(x509.NameOID.COMMON_NAME)[0].value}

Subject Name:
{format_name(obj.subject)}

Issuer Name:
{format_name(obj.issuer)}

Serial Number: {obj.serial_number}
Version: {obj.version.value}
Signature Algorithm: {obj.signature_algorithm_oid._name} ({obj.signature_algorithm_oid.dotted_string})
    Parameters: None

Not Valid Before: {obj.not_valid_before}
Not Valid After: {obj.not_valid_after}

Public Key Info:
{format_public_key(obj.public_key())}

{format_signature(obj.signature)}

Extension: Basic Constraints ({x509.ExtensionOID.BASIC_CONSTRAINTS.dotted_string})
    Critical: {obj.extensions.get_extension_for_oid(x509.ExtensionOID.BASIC_CONSTRAINTS).critical}
    Certificate Authority: {obj.extensions.get_extension_for_oid(x509.ExtensionOID.BASIC_CONSTRAINTS).value.ca}
    Path Length Constraint: {obj.extensions.get_extension_for_oid(x509.ExtensionOID.BASIC_CONSTRAINTS).value.path_length}

Fingerprints:
    SHA-256: {obj.fingerprint(hashes.SHA256()).hex()}
    SHA-1: {obj.fingerprint(hashes.SHA1()).hex()}

{san_info}
"""
    elif obj_type == "CSR":
        info_text = f"""
{obj.subject.get_attributes_for_oid(x509.NameOID.COMMON_NAME)[0].value}

Subject Name:
{format_name(obj.subject)}

Public Key Info:
{format_public_key(obj.public_key())}

{san_info}
"""

    text_area.insert(tk.END, info_text)
    text_area.config(state=tk.DISABLED)

    def on_confirm():
        file_var.set(file_path)
        info_window.destroy()

    def on_cancel():
        info_window.destroy()

    confirm_button = tk.Button(info_window, text="Confirm", command=on_confirm)
    confirm_button.grid(row=1, column=0, padx=10, pady=10)

    cancel_button = tk.Button(info_window, text="Cancel", command=on_cancel)
    cancel_button.grid(row=1, column=1, padx=10, pady=10)

# Function to check if a certificate is a CA certificate
def is_ca_certificate(certificate):
    basic_constraints = certificate.extensions.get_extension_for_oid(x509.ExtensionOID.BASIC_CONSTRAINTS)
    return basic_constraints.value.ca

# General function to sign certificates
def sign_certificate(csr, ca_cert, ca_key, extensions, is_ca=False):
    builder = x509.CertificateBuilder().subject_name(csr.subject).issuer_name(ca_cert.subject).public_key(
        csr.public_key()).serial_number(x509.random_serial_number()).not_valid_before(datetime.now(tz=timezone.utc)).not_valid_after(
        datetime.now(tz=timezone.utc) + timedelta(days=1000))

    builder = builder.add_extension(x509.BasicConstraints(ca=is_ca, path_length=None if not is_ca else 1), critical=True)
    
    for extension in extensions:
        builder = builder.add_extension(extension, critical=False)

    signed_cert = builder.sign(private_key=ca_key, algorithm=hashes.SHA256(), backend=default_backend())
    return signed_cert

# Dictionary to map certificate types to their respective functions
def sign_intermediate_ca_certificate(csr, ca_cert, ca_key):
    return sign_certificate(csr, ca_cert, ca_key, [], is_ca=True)

def sign_web_server_certificate(csr, ca_cert, ca_key):
    return sign_certificate(csr, ca_cert, ca_key, [x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH])])

def sign_user_certificate(csr, ca_cert, ca_key):
    return sign_certificate(csr, ca_cert, ca_key, [x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH])])

def sign_code_signing_certificate(csr, ca_cert, ca_key):
    return sign_certificate(csr, ca_cert, ca_key, [x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CODE_SIGNING])])

def sign_email_certificate(csr, ca_cert, ca_key):
    return sign_certificate(csr, ca_cert, ca_key, [x509.ExtendedKeyUsage([ExtendedKeyUsageOID.EMAIL_PROTECTION])])

def sign_saml_certificate(csr, ca_cert, ca_key):
    return sign_certificate(csr, ca_cert, ca_key, [x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH, ExtendedKeyUsageOID.CLIENT_AUTH, ExtendedKeyUsageOID.CODE_SIGNING])])

signing_functions = {
    "Intermediate CA Certificate": sign_intermediate_ca_certificate,
    "Web Server Certificate": sign_web_server_certificate,
    "User Certificate": sign_user_certificate,
    "Client Authentication Certificate": sign_user_certificate,  # Reuse sign_user_certificate function
    "Code Signing Certificate": sign_code_signing_certificate,
    "Email Certificate": sign_email_certificate,
    "SAML Service Provider": sign_saml_certificate,
}

# Function to save the signed certificate
def save_certificate(cert):
    save_path = filedialog.asksaveasfilename(defaultextension=".pem", filetypes=(("PEM files", "*.pem"), ("All files", "*.*")))
    if save_path:
        with open(save_path, "wb") as cert_file:
            cert_file.write(cert.public_bytes(serialization.Encoding.PEM))

# Function to handle the sign button click
def sign_cert():
    cert_type = selected_cert_type.get()

    # Validate the imported files
    if not all([ca_cert_path.get(), ca_key_path.get(), cert_csr_path.get()]):
        messagebox.showerror("Error", "Please select all required files.")
        return

    # Perform CA checking and key matching
    ca_cert = load_certificate(ca_cert_path.get())
    ca_key = load_private_key(ca_key_path.get())
    cert_csr = load_csr(cert_csr_path.get())

    if not is_ca_certificate(ca_cert):
        messagebox.showerror("Error", "The imported CA certificate cannot sign other certificates.")
        return

    if not match_key_and_cert(ca_key, ca_cert):
        messagebox.showerror("Error", "The imported CA private key does not match the CA certificate.")
        return

    # Generate the signed certificate based on the selected type
    sign_function = signing_functions.get(cert_type)
    if not sign_function:
        messagebox.showerror("Error", "Invalid certificate type selected.")
        return

    signed_cert = sign_function(cert_csr, ca_cert, ca_key)

    # Save the signed certificate to a file
    save_certificate(signed_cert)

    # Inform the user about successful certificate signing
    messagebox.showinfo("Success", "Certificate signing completed.")

# GUI code

# Create the labels and text entry for CA cert path
ca_cert_label = tk.Label(window, text="CA Cert:")
ca_cert_label.grid(row=0, column=0, sticky="w")

ca_cert_path = tk.StringVar()
ca_cert_entry = tk.Entry(window, textvariable=ca_cert_path, state="disabled", width=50)
ca_cert_entry.grid(row=0, column=1, padx=5, pady=5)

ca_cert_button = tk.Button(window, text="Browse", command=lambda: import_file(ca_cert_path, "CA Certificate"))
ca_cert_button.grid(row=0, column=2, padx=5, pady=5)

# Create the labels and text entry for CA key path
ca_key_label = tk.Label(window, text="CA Key:")
ca_key_label.grid(row=1, column=0, sticky="w")

ca_key_path = tk.StringVar()
ca_key_entry = tk.Entry(window, textvariable=ca_key_path, state="disabled", width=50)
ca_key_entry.grid(row=1, column=1, padx=5, pady=5)

ca_key_button = tk.Button(window, text="Browse", command=lambda: import_file(ca_key_path, "CA Key"))
ca_key_button.grid(row=1, column=2, padx=5, pady=5)

# Create the labels and text entry for Cert CSR path
cert_csr_label = tk.Label(window, text="Cert CSR:")
cert_csr_label.grid(row=2, column=0, sticky="w")

cert_csr_path = tk.StringVar()
cert_csr_entry = tk.Entry(window, textvariable=cert_csr_path, state="disabled", width=50)
cert_csr_entry.grid(row=2, column=1, padx=5, pady=5)

cert_csr_button = tk.Button(window, text="Browse", command=lambda: import_file(cert_csr_path, "CSR"))
cert_csr_button.grid(row=2, column=2, padx=5, pady=5)

# Create the label and dropdown list for Cert type selection
cert_type_label = tk.Label(window, text="Cert Type:")
cert_type_label.grid(row=3, column=0, sticky="w")

cert_types = [
    "Intermediate CA Certificate",
    "Web Server Certificate",
    "User Certificate",
    "Client Authentication Certificate",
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