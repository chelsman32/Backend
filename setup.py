"""Run once: creates your .env file with a secret key and owner password."""
import getpass, os, secrets, sys
from werkzeug.security import generate_password_hash

if os.path.exists(".env"):
    sys.exit(".env already exists. Delete it to start over.")
pw = getpass.getpass("Choose an owner password (12+ characters): ")
if len(pw) < 12 or pw != getpass.getpass("Repeat it: "):
    sys.exit("Passwords must match and be 12+ characters.")
fd = os.open(".env", os.O_WRONLY | os.O_CREAT, 0o600)
with os.fdopen(fd, "w") as f:
    f.write(f"""SECRET_KEY='{secrets.token_hex(32)}'
OWNER_PASSWORD_HASH='{generate_password_hash(pw)}'
STRIPE_SECRET_KEY=
STRIPE_WEBHOOK_SECRET=
CURRENCY=usd
BASE_URL=http://localhost:5000
""")
print("Created .env")
