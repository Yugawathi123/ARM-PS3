"""Every path the Python side uses, in one place. Scripts work from any current directory."""
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

DATA = ROOT / "ml" / "data"
DATA_RAW = DATA / "raw"              # downloaded datasets, gitignored
DATA_PROCESSED = DATA / "processed"  # cleaned splits
DATA_SEED = DATA / "seed"            # small hand-made files, committed

MODELS = ROOT / "ml" / "models"      # trained models, gitignored
SMS_MODELS = MODELS / "sms"
URL_MODELS = MODELS / "url"

SHARED = ROOT / "shared"             # rules, policy, schema, golden cases (versioned)
ARTIFACTS_ANDROID = ROOT / "artifacts" / "android"   # exported files the app ships, gitignored
ANDROID = ROOT / "android"
ANDROID_ASSETS = ANDROID / "app" / "src" / "main" / "assets"
