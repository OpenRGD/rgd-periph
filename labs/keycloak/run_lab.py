"""Disposable Keycloak/PostgreSQL provider lab; no real robot or operator data.

Run on dedicated CI/dev host with Docker, never a production robot. All files
and credentials generated in a private temporary directory. No admin bootstrap,
published DB, persistent volume, real enrollment, or PERIPH service startup.
"""
import base64
import json
import os
from pathlib import Path
import re
import secrets
import socket
import subprocess
import sys
import tempfile
import time
from uuid import uuid4

from provider_checks import CheckFailure, run_checks
from authorization_candidate.provider_identity import IdentityDenied

# Digests observed independently in both initial push and PR pulls.
KEYCLOAK = ("quay.io/keycloak/keycloak:26.8.2-3",
            "quay.io/keycloak/keycloak@sha256:7e66a96e4739239070aeaf72e4c5decf0f7f682cfc725b9f7ea2b336eaba38b3")
POSTGRES = ("docker.io/library/postgres:17.12-bookworm",
            "postgres@sha256:1eff563f6c868b9b433566e9f3cf6e5c79fbd3b95bf70ec7277d376cdbfc50d7")
REALM = "rgd-identity-lab"
CLIENTS = ("rgd-human", "rgd-workload", "rgd-reader", "rgd-other-reader")
SCOPE = "rgd.identity.review"


class LabFailure(RuntimeError):
    pass


def command(*args, timeout=120, capture=True):
    # Do not print argv/environment, which can contain generated secrets.
    try:
        proc = subprocess.run(args, stdout=subprocess.PIPE if capture else None,
                              stderr=subprocess.PIPE, check=False, timeout=timeout)
    except (OSError, subprocess.TimeoutExpired):
        raise LabFailure("command_unavailable_or_timeout") from None
    if proc.returncode != 0:
        raise LabFailure("command_failed:" + args[0] + ":" + args[1])
    return proc.stdout.decode("utf-8", errors="replace") if capture else ""


def image(profile):
    tag, expected = profile
    command("docker", "pull", "--platform", "linux/amd64", expected, timeout=240)
    data = json.loads(command("docker", "image", "inspect", expected))[0]
    digests = data.get("RepoDigests", [])
    if expected not in digests or not re.fullmatch(r"[^@]+@sha256:[a-f0-9]{64}", expected):
        raise LabFailure("image_digest_mismatch")
    print("IMAGE", tag, expected, flush=True)
    return expected


def openssl(*args):
    command("openssl", *map(str, args), timeout=30)


def certs(root):
    private = root / "private"
    server = root / "server"
    private.mkdir(mode=0o700)
    server.mkdir(mode=0o755)
    server.chmod(0o755)
    ca = private / "ca.pem"
    key = private / "ca.key"
    openssl("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-sha256",
            "-days", "1", "-subj", "/CN=rgd-lab-ca",
            "-addext", "basicConstraints=critical,CA:TRUE",
            "-addext", "keyUsage=critical,keyCertSign,cRLSign",
            "-keyout", key, "-out", ca)
    for name in ("server", *CLIENTS, "wrong-cert", "feed-server", "feed-consumer"):
        dest = server if name == "server" else private
        certkey = dest / (name + ".key")
        csr = private / (name + ".csr")
        ext = private / (name + ".ext")
        purpose = "serverAuth" if name in ("server", "feed-server") else "clientAuth"
        ext.write_text("basicConstraints=critical,CA:FALSE\n"
                       "keyUsage=critical,digitalSignature,keyEncipherment\n"
                       "extendedKeyUsage=" + purpose + "\n" +
                       ("subjectAltName=DNS:localhost,IP:127.0.0.1\n" if purpose == "serverAuth" else ""))
        openssl("req", "-new", "-newkey", "rsa:2048", "-nodes", "-subj", "/CN="+name,
                "-keyout", certkey, "-out", csr)
        openssl("x509", "-req", "-in", csr, "-CA", ca, "-CAkey", key, "-CAcreateserial",
                "-days", "1", "-sha256", "-extfile", ext, "-out", dest / (name+".pem"))
        # Only server directory is bind-mounted; temporary parent 0700.
        certkey.chmod(0o644 if name == "server" else 0o600)
        (dest / (name+".pem")).chmod(0o644 if name == "server" else 0o600)
    (server / "ca.pem").write_bytes(ca.read_bytes())
    (server / "ca.pem").chmod(0o644)
    key.chmod(0o600)
    return private, server


def realm_config(root, redirect):
    """Explicit realm/client profile, no admin or real-world grants."""
    pwd = secrets.token_urlsafe(32)
    seed = base64.b32encode(secrets.token_bytes(20)).decode("ascii")
    subject = str(uuid4())
    clients = []
    for name in CLIENTS:
        attrs = {
            "x509.subjectdn": "CN="+name,
            "x509.casubjectdn": "CN=rgd-lab-ca",
            "x509.allow.regex.pattern.comparison": "false",
            "tls.client.certificate.bound.access.tokens": "true",
            "use.refresh.tokens": "true" if name == "rgd-human" else "false",
            "client_credentials.use_refresh_token": "false",
        }
        if name == "rgd-human":
            attrs["pkce.code.challenge.method"] = "S256"
        clients.append({
            "clientId": name, "enabled": True, "protocol": "openid-connect",
            "publicClient": False, "clientAuthenticatorType": "client-x509",
            "standardFlowEnabled": name == "rgd-human", "implicitFlowEnabled": False,
            "directAccessGrantsEnabled": False, "serviceAccountsEnabled": name == "rgd-workload",
            "fullScopeAllowed": False, "redirectUris": [redirect] if name == "rgd-human" else [],
            "webOrigins": [], "defaultClientScopes": [], "optionalClientScopes": (
                [SCOPE] if name in ("rgd-human", "rgd-workload") else []),
            "attributes": attrs,
        })
    config = {
        "realm": REALM, "enabled": True, "sslRequired": "all",
        "registrationAllowed": False, "resetPasswordAllowed": False,
        "rememberMe": False, "loginWithEmailAllowed": False,
        "accessTokenLifespan": 120, "ssoSessionIdleTimeout": 300, "ssoSessionMaxLifespan": 600,
        "otpPolicyType": "totp", "otpPolicyAlgorithm": "HmacSHA1",
        "otpPolicyDigits": 6, "otpPolicyPeriod": 30, "otpPolicyLookAheadWindow": 1,
        "clients": clients,
        "clientScopes": [{"name": SCOPE, "protocol": "openid-connect",
            "attributes": {"include.in.token.scope": "true", "display.on.consent.screen": "false"},
            "protocolMappers": [{"name": "exact-reader-audience", "protocol": "openid-connect",
                "protocolMapper": "oidc-audience-mapper", "consentRequired": False,
                "config": {"included.client.audience": "rgd-reader",
                           "id.token.claim": "false", "access.token.claim": "true",
                           "introspection.token.claim": "true"}},
                # With explicit empty default scopes Keycloak may omit sub on
                # persistent human access tokens. Use its actual subject mapper,
                # never fabricate a subject in the resource-server adapter.
                {"name": "provider-subject", "protocol": "openid-connect",
                 "protocolMapper": "oidc-sub-mapper", "consentRequired": False,
                 "config": {"access.token.claim": "true", "introspection.token.claim": "true"}}]}],
        "defaultDefaultClientScopes": [], "defaultOptionalClientScopes": [],
        "users": [{"id": subject, "username": "synthetic-operator", "enabled": True,
                   "email": "synthetic@example.invalid", "emailVerified": True,
                   "firstName": "Synthetic", "lastName": "Operator",
                   "requiredActions": [], "credentials": [
                       {"type": "password", "value": pwd, "temporary": False},
                       {"type": "otp",
                        "secretData": json.dumps({"value": seed}),
                        "credentialData": json.dumps({"subType": "totp", "digits": 6,
                            "counter": 0, "period": 30, "algorithm": "HmacSHA1",
                            "secretEncoding": "BASE32"})}]}],
    }
    mount = root / "realm"
    mount.mkdir(mode=0o755)
    mount.chmod(0o755)
    file = mount / "rgd-identity-lab-realm.json"
    file.write_text(json.dumps(config))
    file.chmod(0o644)  # mounted only to Keycloak inside private temp parent
    return mount, pwd, seed, subject


def envfile(root, name, values):
    path = root / name
    path.write_text("".join(key+"="+value+"\n" for key, value in values.items()))
    path.chmod(0o600)
    return path


def main():
    os.umask(0o077)
    if os.environ.get("RGD_IDENTITY_LAB") != "DISPOSABLE_DEVELOPMENT_ONLY":
        raise LabFailure("explicit_lab_opt_in_required")
    nonce = "rgd-id-" + uuid4().hex[:12]
    names = []
    network = None
    keycloak = image(KEYCLOAK)
    postgres = image(POSTGRES)
    with tempfile.TemporaryDirectory(prefix="rgd-identity-lab-") as td:
        root = Path(td)
        private, server = certs(root)
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            port = s.getsockname()[1]
        origin = "https://localhost:" + str(port)
        redirect = origin + "/rgd-lab-callback"
        realm, pwd, seed, subject = realm_config(root, redirect)
        db_pwd = secrets.token_urlsafe(32)
        db_env = envfile(root, "db.env", {"POSTGRES_DB": "rgd_lab",
                                        "POSTGRES_USER": "rgd_lab", "POSTGRES_PASSWORD": db_pwd})
        kc_env = envfile(root, "kc.env", {"KC_DB": "postgres",
            "KC_DB_URL": "jdbc:postgresql://db:5432/rgd_lab", "KC_DB_USERNAME": "rgd_lab",
            "KC_DB_PASSWORD": db_pwd, "KC_HOSTNAME": origin,
            "KC_HTTP_ENABLED": "false", "KC_HTTPS_CLIENT_AUTH": "request",
            "KC_HTTPS_PROTOCOLS": "TLSv1.3", "KC_HTTPS_CERTIFICATE_FILE": "/lab-tls/server.pem",
            "KC_HTTPS_CERTIFICATE_KEY_FILE": "/lab-tls/server.key",
            "KC_TRUSTSTORE_PATHS": "/lab-tls/ca.pem",
            "JAVA_OPTS_APPEND": "-XX:-UseBASE64Intrinsics"})
        try:
            network = command("docker", "network", "create", nonce).strip()
            db = command("docker", "run", "-d", "--pull=never", "--name", nonce+"-db",
                "--network", network, "--network-alias", "db", "--env-file", str(db_env),
                "--memory", "768m", "--cpus", "1", postgres, timeout=60).strip()
            names.append(db)
            until = time.monotonic()+90
            while True:
                result = subprocess.run(["docker", "exec", db, "pg_isready", "-U", "rgd_lab", "-d", "rgd_lab"],
                                        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=10)
                if result.returncode == 0:
                    break
                if time.monotonic() >= until:
                    raise LabFailure("db_not_ready")
                time.sleep(1)
            kc = command("docker", "run", "-d", "--pull=never", "--name", nonce+"-kc",
                "--network", network, "-p", "127.0.0.1:"+str(port)+":8443",
                "--env-file", str(kc_env), "--memory", "3g", "--cpus", "2",
                "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
                "--mount", "type=bind,src="+str(server)+",dst=/lab-tls,readonly",
                "--mount", "type=bind,src="+str(realm)+",dst=/opt/keycloak/data/import,readonly",
                keycloak, "start", "--import-realm", timeout=90).strip()
            names.append(kc)
            # The running server image has a verified fixed Java build AND an
            # explicit mitigation. Do not use an image tag as security proof.
            java = subprocess.run(["docker", "exec", kc, "java", "-version"],
                                  capture_output=True, timeout=20)
            output = (java.stdout + java.stderr).decode("utf-8", errors="replace")
            if java.returncode != 0 or not re.search(r"21\.0\.13\.1(?:[+\" \n]|$)", output):
                raise LabFailure("java_fixed_runtime_not_verified")
            print("PASS Java 21.0.13.1 fixed build", flush=True)
            run_checks(origin, REALM, SCOPE, redirect, private, pwd, seed, subject)
            flags = command("docker", "exec", kc, "jcmd",
                            "io.quarkus.bootstrap.runner.QuarkusEntryPoint", "VM.flags", "-all", timeout=30)
            if not re.search(r"UseBASE64Intrinsics\s*=\s*false", flags):
                raise LabFailure("java_mitigation_not_verified")
            print("PASS effective JVM mitigation", flush=True)
            print("PASS isolated Keycloak provider lab (identity only, grants_authority=false)", flush=True)
        finally:
            # Only IDs created by this run; no prune, no existing containers.
            failed_cleanup = False
            for cid in reversed(names):
                try:
                    command("docker", "rm", "-fv", cid, timeout=40)
                except LabFailure:
                    failed_cleanup = True
            if network:
                try:
                    command("docker", "network", "rm", network, timeout=30)
                except LabFailure:
                    failed_cleanup = True
            if failed_cleanup:
                raise LabFailure("isolated_cleanup_failed")
            print("PASS isolated lab resources removed", flush=True)


if __name__ == "__main__":
    try:
        main()
    except Exception as error:
        # Print class/safe predefined check code only. No credential-bearing
        # HTTP bodies, request URLs, config, container logs or raw tracebacks.
        print("FAIL provider lab:", str(error) if isinstance(error, (LabFailure, CheckFailure, IdentityDenied)) else type(error).__name__,
              file=sys.stderr)
        sys.exit(1)
