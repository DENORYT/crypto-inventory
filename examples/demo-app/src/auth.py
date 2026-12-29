import hashlib
import requests


def make_token(user_id: str) -> str:
    return hashlib.sha1(user_id.encode()).hexdigest()


def fetch_profile(endpoint: str):
    return requests.get(endpoint, verify=False)


PQC_KEM = "ML-KEM-768"
