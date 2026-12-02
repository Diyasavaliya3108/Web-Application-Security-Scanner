import argparse,json
from pathlib import Path
from urllib.parse import urlparse
import requests
HEADERS=["Content-Security-Policy","X-Content-Type-Options","X-Frame-Options","Referrer-Policy","Strict-Transport-Security"]
PATHS=["/robots.txt","/.git/HEAD","/backup.zip","/server-status"]
def audit(url,allow_http=False,timeout=5):
 u=urlparse(url)
 if u.scheme not in ("http","https") or not u.hostname: raise ValueError("Provide a valid http(s) URL")
 if u.scheme!="https" and not allow_http: raise ValueError("HTTP target requires --allow-http; use only an authorized lab")
 s=requests.Session();s.headers["User-Agent"]="WebAppSecurityAuditor/1.0 (authorized configuration check)"
 r=s.get(url,timeout=timeout,allow_redirects=True)
 findings=[]
 if u.scheme!="https": findings.append({"severity":"HIGH","check":"https","detail":"Target URL uses HTTP; transport is not encrypted."})
 for h in HEADERS:
  if h not in r.headers:
   findings.append({"severity":"LOW" if h in ("Referrer-Policy","X-Frame-Options") else "MEDIUM","check":"missing_header","header":h})
 cookies=[]
 for c in r.cookies:
  flags={"name":c.name,"secure":bool(c.secure),"httponly":bool(c.has_nonstandard_attr("HttpOnly")),"samesite":c.get_nonstandard_attr("SameSite")}
  cookies.append(flags)
  if not flags["secure"] and u.scheme=="https": findings.append({"severity":"MEDIUM","check":"cookie_secure_missing","cookie":c.name})
  if not flags["httponly"]: findings.append({"severity":"LOW","check":"cookie_httponly_missing","cookie":c.name})
 path_results=[]
 for path in PATHS:
  try:
   x=s.get(u.scheme+"://"+u.netloc+path,timeout=timeout,allow_redirects=False)
   path_results.append({"path":path,"status":x.status_code})
   if x.status_code==200 and path in ("/.git/HEAD","/backup.zip","/server-status"):
    findings.append({"severity":"HIGH","check":"potentially_exposed_path","path":path,"status":x.status_code})
  except requests.RequestException as e: path_results.append({"path":path,"error":str(e)})
 return {"target":url,"final_url":r.url,"http_status":r.status_code,"headers":dict(r.headers),
         "cookies":cookies,"path_checks":path_results,"findings":findings,
         "scope_note":"Limited, non-exploitative GET checks only."}
def main():
 p=argparse.ArgumentParser();p.add_argument("url");p.add_argument("--allow-http",action="store_true");p.add_argument("--out",default="web_audit.json");a=p.parse_args()
 try: result=audit(a.url,a.allow_http)
 except (ValueError,requests.RequestException) as e: p.error(str(e))
 o=Path(a.out);o.parent.mkdir(parents=True,exist_ok=True);o.write_text(json.dumps(result,indent=2))
 print("Findings:",len(result["findings"]));[print(x["severity"],x["check"],x.get("header",x.get("path",""))) for x in result["findings"]]
 print("Report:",o)
if __name__=="__main__":main()
