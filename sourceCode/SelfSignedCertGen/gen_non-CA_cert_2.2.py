import tkinter as tk
from tkinter import filedialog, messagebox
from cryptography import x509
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.serialization import pkcs12
from cryptography.x509.oid import NameOID
import datetime
import ipaddress
import os
import platform
import subprocess

# 获取默认前景色
def get_default_fg_color():
    temp_label = tk.Label()
    default_fg = temp_label.cget("fg")
    temp_label.destroy()
    return default_fg

# 获取默认背景色
def get_default_bg_color():
    temp_label = tk.Label()
    default_bg = temp_label.cget("bg")
    temp_label.destroy()
    return default_bg

# 计算前景色和背景色的中间色
def calculate_middle_color(fg, bg):
    # Convert hex to RGB tuple
    fg_rgb = root.winfo_rgb(fg)
    bg_rgb = root.winfo_rgb(bg)
    # Calculate middle color
    middle_rgb = tuple((f + b) // 2 for f, b in zip(fg_rgb, bg_rgb))
    # Convert RGB tuple back to hex
    middle_hex = "#{:04x}{:04x}{:04x}".format(*middle_rgb)
    return middle_hex

# 浏览目录并设置输出路径
def browse_directory():
    directory = filedialog.askdirectory()
    output_path_entry.config(state=tk.NORMAL)
    output_path_entry.delete(0, tk.END)
    output_path_entry.insert(0, directory)
    output_path_entry.config(state=tk.DISABLED)

# 生成证书
def generate_certificate():
    # 获取用户输入的字段值
    common_name = common_name_entry.get()
    organization = organization_entry.get()
    organizational_unit = organizational_unit_entry.get()
    country = country_entry.get()
    state = state_entry.get()
    locality = locality_entry.get()
    email = email_entry.get()
    san = san_entry.get("1.0", tk.END).strip()
    output_path = output_path_entry.get()
    output_filename = output_filename_entry.get()
    pkcs12_password = pkcs12_password_entry.get()
    validity_days = validity_days_entry.get()

    # 验证必填字段是否为空
    if (not common_name or common_name == common_name_placeholder or
        not organization or organization == organization_placeholder or
        not organizational_unit or organizational_unit == organizational_unit_placeholder or
        not country or country == country_placeholder or
        not state or state == state_placeholder or
        not locality or locality == locality_placeholder or
        not email or email == email_placeholder or
        not output_filename or output_filename == output_filename_placeholder or
        not output_path or not validity_days):
        messagebox.showerror("Error", "All fields are required.")
        return

    try:
        validity_days = int(validity_days)
        if validity_days <= 0:
            raise ValueError
    except ValueError:
        messagebox.showerror("Error", "Validity period must be a positive integer.")
        return

    # 生成私钥
    private_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=2048,
        backend=default_backend()
    )

    # 定义证书的主题和颁发者信息
    subject = issuer = x509.Name([
        x509.NameAttribute(NameOID.COMMON_NAME, common_name),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, organization),
        x509.NameAttribute(NameOID.ORGANIZATIONAL_UNIT_NAME, organizational_unit),
        x509.NameAttribute(NameOID.COUNTRY_NAME, country),
        x509.NameAttribute(NameOID.STATE_OR_PROVINCE_NAME, state),
        x509.NameAttribute(NameOID.LOCALITY_NAME, locality),
        x509.NameAttribute(NameOID.EMAIL_ADDRESS, email)
    ])

    # 构建证书签名请求（CSR）
    csr_builder = x509.CertificateSigningRequestBuilder().subject_name(subject)

    # 如果提供了SAN字段，则添加扩展
    if san and san != san_placeholder:
        san_list = []
        for entry in san.split(","):
            entry = entry.strip()
            if ":" not in entry:
                messagebox.showerror("Error", f"Invalid SAN entry: '{entry}'. Expected format: type:value (e.g., dns:example.com)")
                return
            entry_type, entry_value = entry.split(":", 1)
            entry_type = entry_type.strip().lower()
            entry_value = entry_value.strip()
            if entry_type == "email":
                san_list.append(x509.RFC822Name(entry_value))
            elif entry_type == "dns":
                san_list.append(x509.DNSName(entry_value))
            elif entry_type == "ip":
                try:
                    san_list.append(x509.IPAddress(ipaddress.ip_address(entry_value)))
                except ValueError:
                    messagebox.showerror("Error", f"Invalid IP address in SAN: '{entry_value}'")
                    return
            elif entry_type == "uri":
                san_list.append(x509.UniformResourceIdentifier(entry_value))
            else:
                messagebox.showerror("Error", f"Unknown SAN type: '{entry_type}'. Supported: dns, ip, email, uri")
                return
        csr_builder = csr_builder.add_extension(
            x509.SubjectAlternativeName(san_list),
            critical=False
        )

    # 签署CSR
    csr = csr_builder.sign(private_key, hashes.SHA256(), default_backend())

    # 获取当前时间
    current_time = datetime.datetime.utcnow()

    # 构建证书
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

    # 如果提供了SAN字段，则添加扩展
    if san and san != san_placeholder:
        cert_builder = cert_builder.add_extension(
            x509.SubjectAlternativeName(san_list),
            critical=False
        )

    # 签署证书
    certificate = cert_builder.sign(private_key, hashes.SHA256(), default_backend())

    # 定义输出文件路径
    private_key_path = f"{output_path}/{output_filename}.key"
    certificate_path = f"{output_path}/{output_filename}.pem"
    csr_path = f"{output_path}/{output_filename}_CSR.pem"
    pkcs12_path = f"{output_path}/{output_filename}.p12"
    html_path = f"{output_path}/{output_filename}.html"

    # 将私钥、证书和CSR写入文件
    private_key_data = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption()
    )

    certificate_data = certificate.public_bytes(serialization.Encoding.PEM)

    csr_data = csr.public_bytes(serialization.Encoding.PEM)

    with open(private_key_path, "wb") as f:
        f.write(private_key_data)

    with open(certificate_path, "wb") as f:
        f.write(certificate_data)

    with open(csr_path, "wb") as f:
        f.write(csr_data)

    # 生成PKCS12文件
    pkcs12_data = pkcs12.serialize_key_and_certificates(
        name=output_filename.encode(),
        key=private_key,
        cert=certificate,
        cas=None,
        encryption_algorithm=serialization.BestAvailableEncryption(pkcs12_password.encode())
    )

    with open(pkcs12_path, "wb") as f:
        f.write(pkcs12_data)

    # 生成HTML文件以展示证书信息
    private_key_data_str = private_key_data.decode("utf-8")
    certificate_data_str = certificate_data.decode("utf-8")
    csr_data_str = csr_data.decode("utf-8")

    html_content = f"""
    <html>
    <head>
        <title>SSL/TLS Certificate Information</title>
    </head>
    <body>
        <h1>SSL/TLS Certificate Information</h1>
        <h2>Private Key</h2>
        <pre>{private_key_data_str}</pre>
        <h2>Public Key</h2>
        <pre>{certificate_data_str}</pre>
        <h2>Certificate Signing Request (CSR)</h2>
        <pre>{csr_data_str}</pre>
        <h2>SSL/TLS Certificate</h2>
        <pre>{certificate_data_str}</pre>
    </body>
    </html>
    """

    with open(html_path, "w") as f:
        f.write(html_content)

    # 显示成功消息并打开输出目录
    messagebox.showinfo("Success", "Certificate generated successfully!")

    if platform.system() == "Windows":
        os.startfile(output_path)
    elif platform.system() == "Darwin":
        subprocess.call(["open", output_path])
    else:
        subprocess.call(["xdg-open", output_path])

# 输入框获得焦点时清除占位符
def on_focus_in(entry, placeholder):
    if entry.get() == placeholder:
        entry.delete(0, tk.END)
        entry.config(fg=default_fg_color)

# 输入框失去焦点时恢复占位符
def on_focus_out(entry, placeholder):
    if entry.get() == '':
        entry.insert(0, placeholder)
        entry.config(fg=middle_color)

# 文本框获得焦点时清除占位符
def on_text_focus_in(text, placeholder):
    if text.get("1.0", tk.END).strip() == placeholder:
        text.delete("1.0", tk.END)
        text.config(fg=default_fg_color)

# 文本框失去焦点时恢复占位符
def on_text_focus_out(text, placeholder):
    if text.get("1.0", tk.END).strip() == '':
        text.insert("1.0", placeholder)
        text.config(fg=middle_color)

# 创建主窗口
root = tk.Tk()
root.title("Certificate Generator")

# 获取默认颜色
default_fg_color = get_default_fg_color()
default_bg_color = get_default_bg_color()
middle_color = calculate_middle_color(default_fg_color, default_bg_color)

# 定义占位符文本
common_name_placeholder = "e.g., example.com"
organization_placeholder = "e.g., Example Corp"
organizational_unit_placeholder = "e.g., IT Department"
country_placeholder = "e.g., US"
state_placeholder = "e.g., California"
locality_placeholder = "e.g., San Francisco"
email_placeholder = "e.g., user@example.com"
san_placeholder = "e.g., email:example@example.com,dns:www.example.com"
output_filename_placeholder = "e.g., my_certificate"

# 创建UI组件
tk.Label(root, text="Common Name (e.g., example.com):", anchor='w').grid(row=0, column=0, sticky='w')
common_name_entry = tk.Entry(root, width=50, fg=middle_color)
common_name_entry.insert(0, common_name_placeholder)
common_name_entry.bind("<FocusIn>", lambda e: on_focus_in(common_name_entry, common_name_placeholder))
common_name_entry.bind("<FocusOut>", lambda e: on_focus_out(common_name_entry, common_name_placeholder))
common_name_entry.grid(row=0, column=1)

tk.Label(root, text="Organization Name:", anchor='w').grid(row=1, column=0, sticky='w')
organization_entry = tk.Entry(root, width=50, fg=middle_color)
organization_entry.insert(0, organization_placeholder)
organization_entry.bind("<FocusIn>", lambda e: on_focus_in(organization_entry, organization_placeholder))
organization_entry.bind("<FocusOut>", lambda e: on_focus_out(organization_entry, organization_placeholder))
organization_entry.grid(row=1, column=1)

tk.Label(root, text="Organizational Unit:", anchor='w').grid(row=2, column=0, sticky='w')
organizational_unit_entry = tk.Entry(root, width=50, fg=middle_color)
organizational_unit_entry.insert(0, organizational_unit_placeholder)
organizational_unit_entry.bind("<FocusIn>", lambda e: on_focus_in(organizational_unit_entry, organizational_unit_placeholder))
organizational_unit_entry.bind("<FocusOut>", lambda e: on_focus_out(organizational_unit_entry, organizational_unit_placeholder))
organizational_unit_entry.grid(row=2, column=1)

tk.Label(root, text="Country Name (2 letter code):", anchor='w').grid(row=3, column=0, sticky='w')
country_entry = tk.Entry(root, width=50, fg=middle_color)
country_entry.insert(0, country_placeholder)
country_entry.bind("<FocusIn>", lambda e: on_focus_in(country_entry, country_placeholder))
country_entry.bind("<FocusOut>", lambda e: on_focus_out(country_entry, country_placeholder))
country_entry.grid(row=3, column=1)

tk.Label(root, text="State or Province Name:", anchor='w').grid(row=4, column=0, sticky='w')
state_entry = tk.Entry(root, width=50, fg=middle_color)
state_entry.insert(0, state_placeholder)
state_entry.bind("<FocusIn>", lambda e: on_focus_in(state_entry, state_placeholder))
state_entry.bind("<FocusOut>", lambda e: on_focus_out(state_entry, state_placeholder))
state_entry.grid(row=4, column=1)

tk.Label(root, text="Locality Name:", anchor='w').grid(row=5, column=0, sticky='w')
locality_entry = tk.Entry(root, width=50, fg=middle_color)
locality_entry.insert(0, locality_placeholder)
locality_entry.bind("<FocusIn>", lambda e: on_focus_in(locality_entry, locality_placeholder))
locality_entry.bind("<FocusOut>", lambda e: on_focus_out(locality_entry, locality_placeholder))
locality_entry.grid(row=5, column=1)

tk.Label(root, text="Email Address:", anchor='w').grid(row=6, column=0, sticky='w')
email_entry = tk.Entry(root, width=50, fg=middle_color)
email_entry.insert(0, email_placeholder)
email_entry.bind("<FocusIn>", lambda e: on_focus_in(email_entry, email_placeholder))
email_entry.bind("<FocusOut>", lambda e: on_focus_out(email_entry, email_placeholder))
email_entry.grid(row=6, column=1)

tk.Label(root, text="Subject Alternative Name\n(comma separated):", anchor='w', justify='left').grid(row=7, column=0, sticky='w')
san_entry = tk.Text(root, height=4, width=50, fg=middle_color)
san_entry.insert("1.0", san_placeholder)
san_entry.bind("<FocusIn>", lambda e: on_text_focus_in(san_entry, san_placeholder))
san_entry.bind("<FocusOut>", lambda e: on_text_focus_out(san_entry, san_placeholder))
san_entry.grid(row=7, column=1)

tk.Label(root, text="Output Path:", anchor='w').grid(row=8, column=0, sticky='w')
output_path_frame = tk.Frame(root)
output_path_frame.grid(row=8, column=1, sticky='w')
output_path_entry = tk.Entry(output_path_frame, width=40, state=tk.DISABLED)
output_path_entry.grid(row=0, column=0)
tk.Button(output_path_frame, text="Browse", command=browse_directory).grid(row=0, column=1)

tk.Label(root, text="Output Filename:", anchor='w').grid(row=9, column=0, sticky='w')
output_filename_entry = tk.Entry(root, width=50, fg=middle_color)
output_filename_entry.insert(0, output_filename_placeholder)
output_filename_entry.bind("<FocusIn>", lambda e: on_focus_in(output_filename_entry, output_filename_placeholder))
output_filename_entry.bind("<FocusOut>", lambda e: on_focus_out(output_filename_entry, output_filename_placeholder))
output_filename_entry.grid(row=9, column=1)

tk.Label(root, text="PKCS12 Password:", anchor='w').grid(row=10, column=0, sticky='w')
pkcs12_password_entry = tk.Entry(root, show="*", width=50)
pkcs12_password_entry.grid(row=10, column=1)

tk.Label(root, text="Validity Period (days):", anchor='w').grid(row=11, column=0, sticky='w')
validity_days_entry = tk.Entry(root, width=50)
validity_days_entry.grid(row=11, column=1)

tk.Button(root, text="Generate Certificate", command=generate_certificate).grid(row=12, column=1)

root.mainloop()