# setup

```bash
mkdir sn_mfa_api
cd sn_mfa_api
python -m venv venv
source venv/bin/activate        # Mac/Linux
venv\Scripts\activate           # Windows
pip install -r requirements.txt
```

# .env

```bash
SN_INSTANCE=https://dev12345.service-now.com
SN_ADMIN_USER=admin
SN_ADMIN_PASS=yourAdminPassword
```

```bash
uvicorn main:app --reload --port 8000
```
