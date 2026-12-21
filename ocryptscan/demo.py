from __future__ import annotations

import shutil
import tempfile
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from .colours import C, color
from .exporters import EXPORTERS
from .render import render_report
from .scan import scan_path
from .ui import info, ok, section, warn

DEMO_FILES: Dict[str, str] = {
    "app/auth.py": r'''import hashlib, random, ssl, requests, jwt
from Crypto.Cipher import AES, DES

SECRET_KEY = "s3cr3t-Dj4ngo-k3y-do-not-share-81723"
DB_PASSWORD = "Winter2026!"
IV = b"0000000000000000"

def hash_password(password):
    return hashlib.md5(password.encode()).hexdigest()

def file_checksum(path):
    # checksum for cache busting only
    return hashlib.sha1(open(path, "rb").read()).hexdigest()

def make_reset_token():
    return str(random.randint(100000, 999999))

def encrypt(data, key):
    cipher = AES.new(key, AES.MODE_ECB)
    return cipher.encrypt(data)

def legacy(data):
    return DES.new(b"8bytekey", DES.MODE_CBC, iv=b"12345678").encrypt(data)

def derive(pw, salt):
    return hashlib.pbkdf2_hmac("sha256", pw, salt, 1000)

def fetch(url):
    ctx = ssl._create_unverified_context()
    return requests.get(url, verify=False)

def read_token(tok):
    return jwt.decode(tok, options={"verify_signature": False})

def gen_key():
    from cryptography.hazmat.primitives.asymmetric import rsa
    return rsa.generate_private_key(public_exponent=65537, key_size=1024)

def ok_usage():
    return hashlib.md5(b"x", usedforsecurity=False)  # explicitly non-security

def suppressed():
    return hashlib.md5(b"etag")  # nocrypt
''',
    "src/main/java/com/acme/Crypto.java": r'''package com.acme;

import java.security.*;
import java.util.Random;
import javax.crypto.*;
import javax.crypto.spec.*;

public class Crypto {
    private static final byte[] IV_BYTES = new byte[16];

    public byte[] enc(byte[] data, byte[] key) throws Exception {
        Cipher c = Cipher.getInstance("AES");
        c.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(key, "AES"));
        return c.doFinal(data);
    }

    public byte[] enc2(byte[] data) throws Exception {
        Cipher c = Cipher.getInstance("DESede/CBC/PKCS5Padding");
        SecretKeySpec k = new SecretKeySpec("hardcodedkey1234".getBytes(), "AES");
        c.init(Cipher.ENCRYPT_MODE, k, new IvParameterSpec(new byte[16]));
        return c.doFinal(data);
    }

    public String passwordHash(String password) throws Exception {
        MessageDigest md = MessageDigest.getInstance("SHA-1");
        return new String(md.digest(password.getBytes()));
    }

    public KeyPair keys() throws Exception {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
        kpg.initialize(1024);
        return kpg.generateKeyPair();
    }

    public String sessionToken() {
        return Long.toHexString(new Random().nextLong());
    }

    public SSLContext tls() throws Exception {
        SSLContext ctx = SSLContext.getInstance("TLSv1");
        TrustManager[] trustAllCerts = new TrustManager[]{ new X509TrustManager() {
            public void checkServerTrusted(java.security.cert.X509Certificate[] c, String a) { }
            public void checkClientTrusted(java.security.cert.X509Certificate[] c, String a) { }
            public java.security.cert.X509Certificate[] getAcceptedIssuers() { return null; }
        }};
        return ctx;
    }

    public SecretKey pbe(char[] pw, byte[] salt) throws Exception {
        PBEKeySpec spec = new PBEKeySpec(pw, salt, 1000, 256);
        return SecretKeyFactory.getInstance("PBKDF2WithHmacSHA1").generateSecret(spec);
    }
}
''',
    "web/server.js": r'''const crypto = require('crypto');
const jwt = require('jsonwebtoken');
const https = require('https');

process.env.NODE_TLS_REJECT_UNAUTHORIZED = '0';
const JWT_SECRET = 'secret123';
const iv = Buffer.from('aaaaaaaaaaaaaaaa');

function hashPassword(password) {
  return crypto.createHash('md5').update(password).digest('hex');
}

function apiKey() {
  const token = Math.random().toString(36).slice(2);
  return token;
}

function encrypt(text, key) {
  const c = crypto.createCipheriv('aes-256-ecb', key, null);
  return c.update(text, 'utf8', 'hex') + c.final('hex');
}

function legacy(text) {
  const c = crypto.createCipher('aes192', 'password');
  return c.update(text);
}

const agent = new https.Agent({ rejectUnauthorized: false });
const { publicKey } = crypto.generateKeyPairSync('rsa', { modulusLength: 1024 });
const key = crypto.pbkdf2Sync('pw', 'salt', 1000, 32, 'sha256');

function readUser(tok) {
  return jwt.decode(tok);
}
const t = jwt.sign({ u: 1 }, 'changeme-later', { algorithm: 'none' });
''',
    "cmd/client/main.go": r'''package main

import (
	"crypto/des"
	"crypto/md5"
	"crypto/rsa"
	"crypto/rand"
	"crypto/tls"
	"math/rand"
	"net/http"
)

var aesKey = []byte("0123456789abcdef")

func client() *http.Client {
	tr := &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS10}}
	return &http.Client{Transport: tr}
}

func weak() {
	_, _ = des.NewCipher([]byte("8bytekey"))
	sum := md5.Sum([]byte("password"))
	_ = sum
	k, _ := rsa.GenerateKey(rand.Reader, 1024)
	_ = k
	sessionToken := rand.Intn(1000000)
	_ = sessionToken
}
''',
    "public/login.php": r'''<?php
$password_hash = md5($_POST['password']);
$token = mt_rand();
$data = openssl_encrypt($plain, 'aes-256-cbc', $key);
$old = mcrypt_encrypt(MCRYPT_RIJNDAEL_128, $key, $plain, MCRYPT_MODE_ECB);
curl_setopt($ch, CURLOPT_SSL_VERIFYPEER, false);
$hash = password_hash($pw, PASSWORD_BCRYPT, ['cost' => 6]);
$k = hash_pbkdf2("sha256", $pw, $salt, 1000, 32);
$cfg = array("private_key_bits" => 1024);
''',
    "Services/CryptoService.cs": r'''using System.Security.Cryptography;
using System.Net;

public class CryptoService {
    public byte[] Hash(string password) {
        using var md5 = MD5.Create();
        return md5.ComputeHash(System.Text.Encoding.UTF8.GetBytes(password));
    }
    public void Tls() {
        ServicePointManager.SecurityProtocol = SecurityProtocolType.Tls;
        ServicePointManager.ServerCertificateValidationCallback = (s, c, ch, e) => true;
    }
    public SymmetricAlgorithm Alg() {
        var des = TripleDES.Create();
        des.Mode = CipherMode.ECB;
        return des;
    }
    public int Otp() { return new Random().Next(100000, 999999); }
    public byte[] Derive(string pw, byte[] salt) { return new Rfc2898DeriveBytes(pw, salt).GetBytes(32); }
}
''',
    "native/crypt.c": r'''#include <openssl/evp.h>
#include <openssl/rsa.h>
#include <stdlib.h>

static unsigned char iv[16] = {0};

void weak(void) {
    const EVP_CIPHER *c = EVP_des_ede3_cbc();
    const EVP_MD *m = EVP_md5();
    RSA *r = RSA_generate_key(512, RSA_F4, NULL, NULL);
    int session_key = rand();
    SSL_CTX_set_verify(ctx, SSL_VERIFY_NONE, NULL);
}
''',
    "lib/token.rb": r'''require 'digest'
require 'openssl'

def password_digest(password)
  Digest::MD5.hexdigest(password)
end

def api_token
  rand(10**12).to_s
end

http.verify_mode = OpenSSL::SSL::VERIFY_NONE
cipher = OpenSSL::Cipher.new('des-ede3-cbc')
''',
    "deploy/config.yml": r'''database:
  url: postgres://admin:SuperSecretPw9@db.internal:5432/app
tls:
  verify_ssl: false
  ssl_protocols: TLSv1 TLSv1.1 TLSv1.2
  ciphers: "RC4-SHA:DES-CBC3-SHA:ECDHE-RSA-AES128-GCM-SHA256"
signing:
  digest: sha1
  key_size: 1024
jwt_secret: "devsecret"
''',
    "deploy/server.key": "-----BEGIN RSA PRIVATE KEY-----\nMIIBOgIBAAJBAKj34GkxFhD90vcNLYLInFEX6Ppy1tPf9Cnzj4p4WGeKLs1Pt8Qu\n-----END RSA PRIVATE KEY-----\n",
}

# rules the demo must trip at minimum — used for the self-test verdict
DEMO_EXPECT: List[str] = [
    "HASH-PY-001", "RNG-PY-001", "CIPH-PY-003", "CIPH-PY-001", "PW-PY-001", "TLS-PY-001",
    "TLS-PY-003", "JWT-PY-001", "KEY-PY-001", "API-JAVA-001", "CIPH-JAVA-001", "CIPH-JAVA-005",
    "KEY-JAVA-001", "TLS-JAVA-001", "TLS-JS-001", "CIPH-JS-002", "API-JS-001", "TLS-JS-002",
    "KEY-JS-001", "TLS-GO-001", "CIPH-GO-001", "KEY-GO-001", "API-PHP-001", "API-PHP-002",
    "TLS-PHP-001", "TLS-CS-001", "CIPH-CS-002", "KEY-C-001", "TLS-C-001", "TLS-RB-001",
    "TLS-CFG-001", "SEC-ANY-001", "JWT-ANY-001",
]

def run_demo(keep: bool = False, quiet: bool = False, fmt: Optional[str] = None) -> Tuple[Dict[str, Any], bool]:
    """Write the vulnerable corpus to a temp dir, scan it, verify detections, clean up."""
    tmp = Path(tempfile.mkdtemp(prefix="ocryptscan-demo-"))
    try:
        for rel, content in DEMO_FILES.items():
            p = tmp / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(content, encoding="utf-8")
        # force tests/demo paths to count, and show everything
        rep = scan_path(str(tmp), {"min_severity": "info", "force_tests": True, "langs": None,
                                   "excludes": ".git,node_modules"}, live=not quiet)
        hit = {f["rule"] for f in rep["findings"]}
        missing = [r for r in DEMO_EXPECT if r not in hit]
        rep["demo"] = {"expected": len(DEMO_EXPECT), "detected": len(DEMO_EXPECT) - len(missing),
                       "missing": missing, "files": len(DEMO_FILES), "unique_rules_hit": len(hit)}
        passed = not missing
        if fmt:
            print(EXPORTERS[fmt][0](rep))
        elif not quiet:
            render_report(rep)
            section("Self-Test Verdict")
            d = rep["demo"]
            print(f"  │ Corpus files       : {d['files']} (Python, Java, JS, Go, PHP, C#, C, Ruby, YAML, PEM)")
            print(f"  │ Expected detections: {d['expected']}")
            print(f"  │ Detected           : {color(str(d['detected']), C.GREEN if passed else C.ORANGE)}")
            print(f"  │ Unique rules hit   : {d['unique_rules_hit']}")
            if missing:
                warn("Missing: " + ", ".join(missing))
            else:
                ok("All expected weak-crypto patterns detected — engine healthy.")
            supp = rep.get("suppressed", 0)
            info("Inline '# nocrypt' suppressions honoured: " + str(supp))
        return rep, passed
    finally:
        if keep:
            info("Demo corpus kept at " + str(tmp))
        else:
            shutil.rmtree(tmp, ignore_errors=True)
