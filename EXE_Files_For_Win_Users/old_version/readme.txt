Tools for certificate related operation

cert_sign.exe 
This is a tool for signing certificate with CSR and exist CA info (include CA certificate and CA key).
It will verify your CA cert frist to check if this is a valid CA cert which can sign certificate. Then to verify if your certificate matched your CA key.
There are 5 kinds of certificate that are available for this tool.

gen_ca.exe
This is a program for generating CA certificate and CA key. 

gen_cert_HTML.exe
This is for generating a self-signed certificate. You can get a html file which contains cert private key, cert public key, CSR, and a self-signed cert. They all in the pem format for you to easily using.

pem2p12.exe
This will help you to merge your private key with the certificate and convert the cert from pem format to PKCS#12 format.
