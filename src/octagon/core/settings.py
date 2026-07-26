"""Environment-backed settings for the Octagon control plane."""

from __future__ import annotations

from functools import lru_cache
from pathlib import Path

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


def _expand(path: str) -> Path:
    return Path(path).expanduser().resolve()


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
        populate_by_name=True,
    )

    host: str = Field(default="127.0.0.1", alias="OCTAGON_HOST")
    port: int = Field(default=8787, alias="OCTAGON_PORT")
    api_keys: str = Field(default="dev-local-key-change-me", alias="OCTAGON_API_KEYS")
    data_dir: str = Field(default="~/.octagon", alias="OCTAGON_DATA_DIR")
    strict_rails: bool = Field(default=True, alias="OCTAGON_STRICT_RAILS")

    llm_base_url: str = Field(default="https://api.openai.com/v1", alias="OCTAGON_LLM_BASE_URL")
    llm_api_key: str | None = Field(default=None, alias="OCTAGON_LLM_API_KEY")
    llm_model: str = Field(default="gpt-4o-mini", alias="OCTAGON_LLM_MODEL")

    ocr_bin: str = Field(default="ocr", alias="OCR_BIN")

    enable_aig: bool = Field(default=False, alias="OCTAGON_ENABLE_AIG")
    aig_base_url: str = Field(default="http://127.0.0.1:8088", alias="AIG_BASE_URL")

    policy_pack: str = Field(default="configs/policy-packs/default", alias="OCTAGON_POLICY_PACK")
    vulngym_data_dir: str = Field(default="~/.octagon/data/vulngym", alias="VULNGYM_DATA_DIR")

    def api_key_set(self) -> set[str]:
        return {k.strip() for k in self.api_keys.split(",") if k.strip()}

    def resolved_data_dir(self) -> Path:
        path = _expand(self.data_dir)
        path.mkdir(parents=True, exist_ok=True)
        return path

    def resolved_vulngym_dir(self) -> Path:
        return _expand(self.vulngym_data_dir)

    def resolved_policy_pack(self) -> Path:
        candidate = Path(self.policy_pack)
        if candidate.is_absolute():
            return candidate
        # Prefer repo-relative path when running from checkout.
        repo_candidate = Path.cwd() / candidate
        if repo_candidate.exists():
            return repo_candidate.resolve()
        return candidate.resolve()


@lru_cache
def get_settings() -> Settings:
    return Settings()
