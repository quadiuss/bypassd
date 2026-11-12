import urllib.request
try: print("urllib", urllib.request.urlopen("https://store.steampowered.com/", timeout=30).status)
except Exception as e: print("urllib ERR", type(e).__name__, str(e)[:80])
