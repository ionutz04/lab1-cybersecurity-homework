# README


## Comands for generating the root_ca and intermediate_ca

```bash
python3 -m venv ./venv
source ./venv/bin/activate
pip install -r requirements.txt
python3 generate_cas.py
python3 generate_leafs.py
```

## Commands for deploy

```bash
cd deploy
docker compose up -d
```

## Demonstrate that each deployed certificate can be validated against the Root CA.

```bash
cd ../ # return to the root directory for this project
count=3
for i in $(seq "$count"); do curl -sS --cacert root/ca.crt --resolve "org.iground.dev${i}:844${i}:127.0.0.1" "https://org.iground.dev${i}:844${i}/"; echo; done

```

>[!NOTE]
> If you want to access the website to see the message that the apache-php webservers are using TLS, then add the `root_ca` as a trusted CertificateAuthority, and try to connect.
> This should be the output

![output](media/image.png)
