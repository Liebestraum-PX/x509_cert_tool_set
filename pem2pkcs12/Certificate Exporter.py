import tkinter as tk
from tkinter import filedialog, messagebox
from OpenSSL import crypto

# Create the window
window = tk.Tk()
window.title("Certificate Exporter")

# Function to be executed when the "Upload Private Key File" button is clicked
def upload_private_key():
    private_key_path = filedialog.askopenfilename(filetypes=[("PEM Files", "*.pem")])
    if private_key_path:
        private_key_entry.delete(0, tk.END)
        private_key_entry.insert(tk.END, private_key_path)

# Function to be executed when the "Upload Certificate File" button is clicked
def upload_certificate():
    certificate_path = filedialog.askopenfilename(filetypes=[("PEM Files", "*.pem")])
    if certificate_path:
        certificate_entry.delete(0, tk.END)
        certificate_entry.insert(tk.END, certificate_path)

# Function to be executed when the "Export" button is clicked
def export_certificate():
    private_key_path = private_key_entry.get()
    certificate_path = certificate_entry.get()
    password = password_entry.get()
    confirm_password = confirm_password_entry.get()

    if not private_key_path or not certificate_path:
        messagebox.showerror("Error", "Please upload the private key and certificate files.")
        return

    if password != confirm_password:
        messagebox.showerror("Error", "Passwords do not match!")
        return

    export_path = filedialog.asksaveasfilename(defaultextension=".p12", filetypes=[("PKCS#12 Files", "*.p12")])
    if not export_path:
        return

    try:
        p12 = crypto.PKCS12()

        with open(private_key_path, "rb") as private_key_file:
            private_key_data = private_key_file.read()
            private_key = crypto.load_privatekey(crypto.FILETYPE_PEM, private_key_data)
            p12.set_privatekey(private_key)

        with open(certificate_path, "rb") as certificate_file:
            certificate_data = certificate_file.read()
            certificate = crypto.load_certificate(crypto.FILETYPE_PEM, certificate_data)
            p12.set_certificate(certificate)

        p12_data = p12.export(password.encode())

        with open(export_path, "wb") as p12_file:
            p12_file.write(p12_data)

        messagebox.showinfo("Success", "Certificate exported successfully!")
    except Exception as e:
        messagebox.showerror("Error", f"Failed to export certificate: {str(e)}")




# Create the private key file label and entry
private_key_label = tk.Label(window, text="Private Key File:")
private_key_label.grid(row=0, column=0, padx=10, pady=5, sticky=tk.W)
private_key_entry = tk.Entry(window, width=50)
private_key_entry.grid(row=0, column=1, padx=10, pady=5)
private_key_button = tk.Button(window, text="Upload Private Key File", command=upload_private_key)
private_key_button.grid(row=0, column=2, padx=10, pady=5)

# Create the certificate file label and entry
certificate_label = tk.Label(window, text="Certificate File:")
certificate_label.grid(row=1, column=0, padx=10, pady=5, sticky=tk.W)
certificate_entry = tk.Entry(window, width=50)
certificate_entry.grid(row=1, column=1, padx=10, pady=5)
certificate_button = tk.Button(window, text="Upload Certificate File", command=upload_certificate)
certificate_button.grid(row=1, column=2, padx=10, pady=5)

# Create the password label and entry
password_label = tk.Label(window, text="Password:")
password_label.grid(row=2, column=0, padx=10, pady=5, sticky=tk.W)
password_entry = tk.Entry(window,width=50, show="*")
password_entry.grid(row=2, column=1, padx=10, pady=5)

# Create the confirm password label and entry
confirm_password_label = tk.Label(window, text="Confirm Password:")
confirm_password_label.grid(row=3, column=0, padx=10, pady=5, sticky=tk.W)
confirm_password_entry = tk.Entry(window,width=50, show="*")
confirm_password_entry.grid(row=3, column=1, padx=10, pady=5)

# Create the export button
export_button = tk.Button(window, text="Export", command=export_certificate)
export_button.grid(row=4, column=0, columnspan=3, padx=10, pady=10)

# Start the main event loop
window.mainloop()
