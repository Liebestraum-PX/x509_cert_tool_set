import datetime  # 确保导入 datetime 模块
import tkinter as tk
from tkinter import filedialog, messagebox
import re
import logging
from cryptography import x509
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

logging.basicConfig(level=logging.INFO, format='%(levelname)s: %(message)s')

def validate_country_name(country_name):
    return re.match(r"^[A-Za-z]{2}$", country_name)

def validate_key_size(key_size):
    return key_size in ("2048", "4096")

def validate_text_input(text):
    return bool(re.match(r"^[A-Za-z0-9\s]+$", text))

def generate_private_key(key_size=4096):
    return rsa.generate_private_key(
        public_exponent=65537,
        key_size=key_size,
        backend=default_backend()
    )

def generate_certificate(private_key, subject, validity_days, signature_algorithm):
    try:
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
            datetime.datetime.now(datetime.timezone.utc)
        ).not_valid_after(
            datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(days=validity_days)
        ).add_extension(
            basic_constraints,
            critical=True
        ).sign(private_key, signature_algorithm, default_backend())

        return certificate
    except Exception as e:
        logging.error(f"Failed to generate certificate: {e}")
        return None

def save_to_files(private_key, certificate, filepath):
    try:
        # Save private key to file
        with open(f"{filepath}_private.key", "wb") as f:
            f.write(private_key.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.PKCS8,
                encryption_algorithm=serialization.NoEncryption()
            ))

        # Save certificate to file
        with open(f"{filepath}_certificate.pem", "wb") as f:
            f.write(certificate.public_bytes(serialization.Encoding.PEM))

        logging.info(f"CA private key saved to {filepath}_private.key")
        logging.info(f"CA certificate saved to {filepath}_certificate.pem")
    except IOError as e:
        logging.error(f"Error saving files: {e}")

def prompt_signature_algorithm():
    algorithms = {
        "SHA-256 with RSA": hashes.SHA256,
        "SHA-384 with RSA": hashes.SHA384,
        "SHA-512 with RSA": hashes.SHA512,
    }
    return algorithms

def generate_ca_certificate(entry_fields, signature_algorithm_var, key_size_var):
    key_size = key_size_var.get()
    country = entry_fields['Country'].get()
    state = entry_fields['State'].get()
    locality = entry_fields['Locality'].get()
    organization = entry_fields['Organization'].get()
    organizational_unit = entry_fields['Organizational Unit'].get()
    common_name = entry_fields['Common Name'].get()
    validity_days = entry_fields['Validity Days'].get()
    signature_algorithm_name = signature_algorithm_var.get()

    # Input validation
    for field_name, field_value in entry_fields.items():
        if not field_value.get().strip():
            messagebox.showerror("Error", f"The field '{field_name}' cannot be empty.")
            return
        if field_name != 'Validity Days' and not validate_text_input(field_value.get()):
            messagebox.showerror("Error", f"The field '{field_name}' contains invalid characters.")
            return

    if not validate_country_name(country):
        messagebox.showerror("Error", "Invalid country name. Please provide a two-character country code.")
        return
    if not validate_key_size(key_size):
        messagebox.showerror("Error", "Invalid key size. Please choose either 2048 or 4096.")
        return
    try:
        validity_days = int(validity_days)
    except ValueError:
        messagebox.showerror("Error", "Validity Days must be a number.")
        return

    private_key = generate_private_key(int(key_size))

    subject = x509.Name([
        x509.NameAttribute(NameOID.COUNTRY_NAME, country),
        x509.NameAttribute(NameOID.STATE_OR_PROVINCE_NAME, state),
        x509.NameAttribute(NameOID.LOCALITY_NAME, locality),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, organization),
        x509.NameAttribute(NameOID.ORGANIZATIONAL_UNIT_NAME, organizational_unit),
        x509.NameAttribute(NameOID.COMMON_NAME, common_name),
    ])

    algorithms = prompt_signature_algorithm()
    selected_algorithm = algorithms.get(signature_algorithm_name, hashes.SHA256)()

    certificate = generate_certificate(private_key, subject, validity_days, selected_algorithm)
    if certificate:
        filepath = filedialog.asksaveasfilename(defaultextension=".pem", title="Select Save Location",
                                                filetypes=(("PEM files", "*.pem"), ("All files", "*.*")))
        if filepath:
            save_to_files(private_key, certificate, filepath)
            messagebox.showinfo("Success", "CA Certificate generated and saved successfully!")

def create_gui():
    root = tk.Tk()
    root.title("CA Certificate Generator")

    fields = ['Country', 'State', 'Locality', 'Organization', 'Organizational Unit', 'Common Name',
              'Validity Days']

    entry_fields = {}
    for field in fields:
        row = tk.Frame(root)
        label = tk.Label(row, width=22, text=field + ": ", anchor='w')
        entry = tk.Entry(row)
        entry_fields[field] = entry
        row.pack(side=tk.TOP, fill=tk.X, padx=5, pady=5)
        label.pack(side=tk.LEFT)
        entry.pack(side=tk.RIGHT, expand=tk.YES, fill=tk.X)

    entry_fields['Country'].insert(0, "CN")
    entry_fields['State'].insert(0, "LN")
    entry_fields['Locality'].insert(0, "DL")
    entry_fields['Validity Days'].insert(0, "3650")

    signature_algorithm_var = tk.StringVar(root)
    signature_algorithm_var.set("SHA-256 with RSA")  # default value

    algorithms = prompt_signature_algorithm()
    row = tk.Frame(root)
    label = tk.Label(row, width=22, text="Signature Algorithm: ", anchor='w')
    option_menu = tk.OptionMenu(row, signature_algorithm_var, *algorithms.keys())
    option_menu.config(width=20)
    row.pack(side=tk.TOP, fill=tk.X, padx=5, pady=5)
    label.pack(side=tk.LEFT)
    option_menu.pack(side=tk.RIGHT, expand=tk.YES, fill=tk.X)

    key_size_var = tk.StringVar(root)
    key_size_var.set("4096")  # default value
    row = tk.Frame(root)
    label = tk.Label(row, width=22, text="Key Size: ", anchor='w')
    key_size_menu = tk.OptionMenu(row, key_size_var, "2048", "4096")
    key_size_menu.config(width=20)
    row.pack(side=tk.TOP, fill=tk.X, padx=5, pady=5)
    label.pack(side=tk.LEFT)
    key_size_menu.pack(side=tk.RIGHT, expand=tk.YES, fill=tk.X)

    generate_button = tk.Button(root, text="Generate CA Certificate",
                                command=lambda: generate_ca_certificate(entry_fields, signature_algorithm_var, key_size_var))
    generate_button.pack(side=tk.RIGHT, padx=5, pady=5)

    root.mainloop()

create_gui()