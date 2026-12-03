"""Configurações do usuário (chaves de API opcionais e preferências)."""
from __future__ import annotations

import copy
import json
import os
import threading

from . import paths

DEFAULTS = {
    "api_keys": {
        "virustotal": "",
        "abuseipdb": "",
        "hibp": "",
        "urlscan": "",
        "github": "",
    },
    "nsfw": False,          # incluir sites adultos na busca de username
    "threads": 32,          # consultas simultâneas
    "timeout": 12,          # segundos por consulta
    "historico": True,      # guardar histórico de buscas (só no aparelho)
}

# nome exibido, para que serve, onde conseguir (todas têm plano gratuito, exceto HIBP)
API_KEYS_INFO = {
    "virustotal": ("VirusTotal", "reputação de links, domínios, IPs e arquivos (grátis)",
                   "https://www.virustotal.com/gui/join-us"),
    "abuseipdb": ("AbuseIPDB", "denúncias de abuso/ataques vindos de um IP (grátis)",
                  "https://www.abuseipdb.com/register"),
    "urlscan": ("urlscan.io", "escanear links em sandbox, com print da página (grátis)",
                "https://urlscan.io/user/signup"),
    "github": ("GitHub token", "aumenta o limite de consultas ao GitHub (grátis)",
               "https://github.com/settings/tokens"),
    "hibp": ("Have I Been Pwned", "vazamentos por e-mail na base do HIBP (pago)",
             "https://haveibeenpwned.com/API/Key"),
}


class Config:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._data = copy.deepcopy(DEFAULTS)
        self._loaded = False

    def _load(self) -> None:
        if self._loaded:
            return
        self._loaded = True
        try:
            with open(paths.CONFIG_FILE, encoding="utf-8") as f:
                saved = json.load(f)
        except (OSError, ValueError):
            return
        if isinstance(saved, dict):
            for k, v in saved.items():
                if k == "api_keys" and isinstance(v, dict):
                    self._data["api_keys"].update({a: str(b) for a, b in v.items()})
                elif k in DEFAULTS:
                    self._data[k] = v

    def get(self, key, default=None):
        with self._lock:
            self._load()
            return self._data.get(key, default)

    def set(self, key, value) -> None:
        with self._lock:
            self._load()
            self._data[key] = value
        self.save()

    def api_key(self, name: str) -> str | None:
        env = os.environ.get(f"OSINT_{name.upper()}_KEY")
        if env:
            return env.strip()
        with self._lock:
            self._load()
            v = (self._data.get("api_keys") or {}).get(name, "")
        return v.strip() or None

    def set_api_key(self, name: str, value: str) -> None:
        with self._lock:
            self._load()
            self._data.setdefault("api_keys", {})[name] = value.strip()
        self.save()

    def save(self) -> None:
        paths.ensure_dirs()
        tmp = paths.CONFIG_FILE.with_suffix(".tmp")
        with self._lock:
            data = json.dumps(self._data, indent=2, ensure_ascii=False)
        with open(tmp, "w", encoding="utf-8") as f:
            f.write(data)
        try:
            os.chmod(tmp, 0o600)  # as chaves de API ficam só para o seu usuário
        except OSError:
            pass
        os.replace(tmp, paths.CONFIG_FILE)


cfg = Config()
