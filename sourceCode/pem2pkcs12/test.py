from OpenSSL import crypto

# 检查是否有 PKCS12 属性
if hasattr(crypto, 'PKCS12'):
    print("PKCS12 is supported.")
else:
    print("PKCS12 is not supported.")