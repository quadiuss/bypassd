import requests
try: print("requests", requests.get("https://store.steampowered.com/", timeout=30).status_code)
except Exception as e: print("requests ERR", type(e).__name__, str(e)[:80])
