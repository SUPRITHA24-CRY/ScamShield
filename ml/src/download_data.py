"""Download the UCI SMS Spam Collection dataset into ml/data/raw/."""

from pathlib import Path
import urllib.request
import zipfile

DATASET_URL = "https://archive.ics.uci.edu/static/public/228/sms+spam+collection.zip"
RAW_DIR = Path(__file__).resolve().parent.parent / "data" / "raw"
ZIP_PATH = RAW_DIR / "sms_spam_collection.zip"
TARGET_FILE = RAW_DIR / "SMSSpamCollection"


def download_dataset() -> Path:
    RAW_DIR.mkdir(parents=True, exist_ok=True)
    if TARGET_FILE.exists():
        print(f"Dataset already exists at: {TARGET_FILE}")
        return TARGET_FILE

    print(f"Downloading SMS Spam Collection from {DATASET_URL} ...")
    urllib.request.urlretrieve(DATASET_URL, ZIP_PATH)

    print(f"Extracting {ZIP_PATH} ...")
    with zipfile.ZipFile(ZIP_PATH, "r") as zf:
        zf.extractall(RAW_DIR)

    if ZIP_PATH.exists():
        ZIP_PATH.unlink()

    if not TARGET_FILE.exists():
        raise FileNotFoundError(f"Expected {TARGET_FILE} after extraction, but it was not found.")

    print(f"Dataset ready at: {TARGET_FILE}")
    return TARGET_FILE


if __name__ == "__main__":
    download_dataset()
