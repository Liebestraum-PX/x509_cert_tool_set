import tkinter as tk
from tkinter import filedialog, messagebox
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.serialization.pkcs12 import load_key_and_certificates, serialize_key_and_certificates
from cryptography import x509

def create_window():
    window = tk.Tk()
    window.title("Certificate Manager")
    create_ui_components(window)
    window.mainloop()

def create_ui_components(window):
    # Private Key and Certificate Section
    create_label(window, "Private Key File:", 0, 0)
    private_key_entry = create_entry(window, 0, 1)
    create_button(window, "Upload Private Key File", lambda: upload_file(private_key_entry), 0, 2)

    create_label(window, "Certificate File:", 1, 0)
    certificate_entry = create_entry(window, 1, 1)
    create_button(window, "Upload Certificate File", lambda: upload_file(certificate_entry), 1, 2)

    create_label(window, "Password:", 2, 0)
    password_entry = create_entry(window, 2, 1, show="*")

    create_label(window, "Confirm Password:", 3, 0)
    confirm_password_entry = create_entry(window, 3, 1, show="*")

    create_button(window, "Verify", lambda: verify_certificate_and_key(
        private_key_entry.get(), certificate_entry.get()), 4, 0)

    create_button(window, "Export PKCS#12 Cert", lambda: export_certificate(
        private_key_entry.get(), certificate_entry.get(), password_entry.get(), confirm_password_entry.get()), 4, 1)

    # PKCS#12 Section
    create_label(window, "PKCS#12 File:", 5, 0)
    pkcs12_entry = create_entry(window, 5, 1)
    create_button(window, "Upload PKCS#12 File", lambda: upload_file(pkcs12_entry), 5, 2)

    create_label(window, "PKCS#12 Password:", 6, 0)
    pkcs12_password_entry = create_entry(window, 6, 1, show="*")

    # Read and Export PEM Section
    create_button(window, "Read Info", lambda: read_certificate_info(
        pkcs12_entry.get(), pkcs12_password_entry.get()), 7, 0)
    create_button(window, "Export PEM Cert and Key", lambda: export_pem_certificate(
        pkcs12_entry.get(), pkcs12_password_entry.get()), 7, 1)

def create_label(window, text, row, column):
    label = tk.Label(window, text=text)
    label.grid(row=row, column=column, padx=10, pady=5, sticky=tk.W)

def create_entry(window, row, column, show=None):
    entry = tk.Entry(window, width=50, show=show)
    entry.grid(row=row, column=column, padx=10, pady=5)
    return entry

def create_button(window, text, command, row, column, columnspan=1):
    button = tk.Button(window, text=text, command=command)
    button.grid(row=row, column=column, columnspan=columnspan, padx=10, pady=5)

def upload_file(entry):
    filetypes = [
        ("PEM Files", "*.pem"),
        ("DER Files", "*.der"),
        ("PKCS#12 Files", "*.p12"),
        ("PKCS#12 Files", "*.pfx"),
        ("Key Files", "*.key"),
        ("All Files", "*.*")
    ]
    path = filedialog.askopenfilename(filetypes=filetypes)
    if path:
        entry.delete(0, tk.END)
        entry.insert(tk.END, path)

def export_certificate(private_key_path, certificate_path, password, confirm_password):
    if not private_key_path or not certificate_path:
        messagebox.showerror("Error", "Please upload the private key and certificate files.")
        return

    if password != confirm_password:
        messagebox.showerror("Error", "Passwords do not match!")
        return

    try:
        with open(private_key_path, "rb") as private_key_file:
            private_key_data = private_key_file.read()
            private_key = serialization.load_pem_private_key(private_key_data, password=None)

        with open(certificate_path, "rb") as certificate_file:
            certificate_data = certificate_file.read()
            certificate = x509.load_pem_x509_certificate(certificate_data)

        export_path = filedialog.asksaveasfilename(defaultextension=".p12", filetypes=[("PKCS#12 Files", "*.p12")])
        if not export_path:
            return

        p12_data = serialize_key_and_certificates(
            name=None,
            key=private_key,
            cert=certificate,
            cas=None,
            encryption_algorithm=serialization.BestAvailableEncryption(password.encode())
        )

        with open(export_path, "wb") as p12_file:
            p12_file.write(p12_data)

        messagebox.showinfo("Success", "Certificate exported successfully!")
    except Exception as e:
        messagebox.showerror("Error", f"Failed to export certificate: {str(e)}")

def verify_certificate_and_key(private_key_path, certificate_path):
    if not private_key_path or not certificate_path:
        messagebox.showerror("Error", "Please upload the private key and certificate files.")
        return

    try:
        with open(private_key_path, "rb") as private_key_file:
            private_key_data = private_key_file.read()
            private_key = serialization.load_pem_private_key(private_key_data, password=None)

        with open(certificate_path, "rb") as certificate_file:
            certificate_data = certificate_file.read()
            certificate = x509.load_pem_x509_certificate(certificate_data)

        if validate_certificate_and_key(private_key, certificate):
            messagebox.showinfo("Success", "Certificate and private key match!")
        else:
            messagebox.showerror("Error", "Certificate and private key do not match!")
    except Exception as e:
        messagebox.showerror("Error", f"Verification failed: {str(e)}")

def read_certificate_info(pkcs12_path, pkcs12_password):
    if not pkcs12_path:
        messagebox.showerror("Error", "Please upload the PKCS#12 file.")
        return

    try:
        with open(pkcs12_path, "rb") as pkcs12_file:
            pkcs12_data = pkcs12_file.read()
            private_key, certificate, additional_certificates = load_key_and_certificates(
                pkcs12_data, password=pkcs12_password.encode())

        cert_info = certificate_info_to_text(certificate)
        messagebox.showinfo("Certificate Info", cert_info)
    except Exception as e:
        messagebox.showerror("Error", f"Failed to read certificate info: {str(e)}")

def export_pem_certificate(pkcs12_path, pkcs12_password):
    if not pkcs12_path:
        messagebox.showerror("Error", "Please upload the PKCS#12 file.")
        return

    try:
        with open(pkcs12_path, "rb") as pkcs12_file:
            pkcs12_data = pkcs12_file.read()
            private_key, certificate, additional_certificates = load_key_and_certificates(
                pkcs12_data, password=pkcs12_password.encode())

        # Choose base filename for PEM outputs
        base_filename = filedialog.asksaveasfilename(defaultextension=".pem", filetypes=[("PEM Files", "*.pem")])
        if not base_filename:
            return

        cert_filename = base_filename.rsplit('.', 1)[0] + ".pem"
        key_filename = base_filename.rsplit('.', 1)[0] + ".key"

        with open(cert_filename, "wb") as cert_file:
            cert_file.write(certificate.public_bytes(serialization.Encoding.PEM))
            # Write additional certificates (certificate chain)
            for additional_cert in additional_certificates:
                cert_file.write(additional_cert.public_bytes(serialization.Encoding.PEM))

        with open(key_filename, "wb") as key_file:
            key_file.write(private_key.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.TraditionalOpenSSL,
                encryption_algorithm=serialization.NoEncryption()
            ))

        messagebox.showinfo("Success", "PEM certificate and key exported successfully, including the certificate chain!")
    except Exception as e:
        messagebox.showerror("Error", f"Failed to export PEM: {str(e)}")

def validate_certificate_and_key(private_key, certificate):
    test_message = b"Hello World"
    try:
        signature = private_key.sign(
            test_message,
            padding.PKCS1v15(),
            hashes.SHA256()
        )
    except Exception:
        return False

    public_key = certificate.public_key()
    try:
        public_key.verify(
            signature,
            test_message,
            padding.PKCS1v15(),
            hashes.SHA256()
        )
        return True
    except Exception:
        return False

def certificate_info_to_text(certificate):
    info = []
    info.append(f"Subject: {certificate.subject}")
    info.append(f"Issuer: {certificate.issuer}")
    info.append(f"Serial Number: {certificate.serial_number}")
    info.append(f"Version: {certificate.version.name}")
    info.append(f"Not Valid Before: {certificate.not_valid_before}")
    info.append(f"Not Valid After: {certificate.not_valid_after}")
    
    info.append("\nExtensions:")
    for ext in certificate.extensions:
        info.append(f"  {ext.oid}: {ext.value}")
    
    return "\n".join(info)

# Run the application
create_window()