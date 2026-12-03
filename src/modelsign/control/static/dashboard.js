"use strict";
let credential = "";
let snapshot = null;
let offset = 0;
const byId = id => document.getElementById(id);
function message(text, error=false) {
  byId("message").textContent = text;
  byId("message").className = error ? "error" : "";
}
async function api(path, method="GET", data) {
  const response = await fetch("/v1/" + path, {
    method, credentials: "omit", cache: "no-store", redirect: "error",
    headers: {"Authorization": "Bearer " + credential, "Content-Type": "application/json"},
    body: data === undefined ? undefined : JSON.stringify(data)
  });
  const result = await response.json();
  if (!response.ok) throw new Error(result.detail || "Request failed");
  return result;
}
function table(id, rows) {
  const target = byId(id);
  target.replaceChildren();
  for (const values of rows) {
    const tr = document.createElement("tr");
    for (const value of values) {
      const td = document.createElement("td");
      if (value instanceof Node) td.append(value); else td.textContent = String(value ?? "—");
      tr.append(td);
    }
    target.append(tr);
  }
}
function clearSecret() { byId("issued-token").value=""; byId("new-secret").hidden=true; }
function disconnect() {
  credential="";snapshot=null;offset=0;clearSecret();byId("console").hidden=true;
  byId("login").hidden=false;byId("connection").textContent="Not connected";
  for (const id of ["rules","models","credentials","events"]) byId(id).replaceChildren();
}
async function refresh() {
  const state=await api("status?offset="+offset+"&limit=25");snapshot=state;
  byId("scope").textContent=state.issuer + " / " + state.audience;
  byId("sequence").textContent=state.bundle ? state.bundle.sequence : "—";
  byId("expiry").textContent=state.bundle ? "Expires " + state.bundle.expires_at : "No bundle published";
  byId("rule-count").textContent=state.counts.rules;
  byId("model-count").textContent=state.counts.models;
  table("rules",state.rules.map(r=>[r.model,r.floor,r.disabled ? "Blocked" : "Enabled"]));
  table("models",state.models.map(r=>[r.model,r.version,r.node,r.accepted_at,r.binding]));
  table("events",state.events.map(r=>[r.at,r.actor,r.event,r.detail + (r.detail_truncated ? " … (truncated)" : "")]));
  table("credentials",state.credentials.map(r=>{
    const button=document.createElement("button");
    button.className="secondary";button.textContent="Revoke";button.disabled=Boolean(r.revoked);
    button.addEventListener("click",()=>action(async()=>{
      if (!confirm("Revoke credential " + r.id + "? New requests using it will fail.")) return;
      await api("credentials/revoke","POST",{name:r.id});await refresh();
      message("Credential revoked: " + r.id);
    }));
    return [r.id,r.role,(JSON.parse(r.models).join(", ") || "Administrator") + (r.grant_count>10 ? " (+"+(r.grant_count-10)+" more)" : ""),r.revoked ? "Revoked" : "Active",button];
  }));
  byId("previous").disabled=offset===0;
  byId("next").disabled=offset+25>=Math.max(...Object.values(state.counts));
  byId("console").hidden=false;byId("login").hidden=true;
  byId("connection").textContent="Connected · " + state.issuer;
}
async function action(fn) {
  try { await fn(); } catch (error) { message(error.message,true); }
}
byId("login-form").addEventListener("submit",event=>{
  event.preventDefault();credential=byId("admin-token").value;byId("admin-token").value="";
  action(async()=>{try {await refresh();message("Connected to deployment authority.");}
    catch(error){disconnect();throw error;}});
});
byId("refresh").addEventListener("click",()=>action(refresh));
byId("logout").addEventListener("click",()=>{disconnect();message("Disconnected.");});
byId("bundle-form").addEventListener("submit",event=>{
  event.preventDefault();action(async()=>{
    const file=byId("bundle-file").files[0];
    if(!file || file.size>1048576) throw new Error("Choose a signed JSON bundle no larger than 1 MiB.");
    const bundle=JSON.parse(await file.text());
    await api("bundle","PUT",bundle);await refresh();message("Signed trust bundle published.");
  });
});
byId("rule-form").addEventListener("submit",event=>{
  event.preventDefault();action(async()=>{
    const version=Number(byId("floor").value);
    if(!Number.isSafeInteger(version)||version<0) throw new Error("Version must be a nonnegative safe integer.");
    await api("rules","PUT",{model_id:byId("model-id").value,min_security_version:version,disabled:byId("disabled").checked});
    await refresh();message("Model policy saved.");
  });
});
byId("credential-form").addEventListener("submit",event=>{
  event.preventDefault();action(async()=>{
    clearSecret();const role=byId("credential-role").value;
    const models=role==="admin" ? [] : byId("credential-models").value.split("\n").map(x=>x.trim()).filter(Boolean);
    const result=await api("credentials","POST",{name:byId("credential-name").value,role,models});
    byId("issued-token").value=result.token;byId("new-secret").hidden=false;
    await refresh();message("Credential created. Copy it to your secret store now.");
  });
});
byId("copy-token").addEventListener("click",()=>action(async()=>{
  await navigator.clipboard.writeText(byId("issued-token").value);message("Credential copied.");
}));
byId("clear-token").addEventListener("click",clearSecret);
byId("export").addEventListener("click",()=>{
  if(!snapshot)return;
  const url=URL.createObjectURL(new Blob([JSON.stringify(snapshot,null,2)],{type:"application/json"}));
  const a=document.createElement("a");a.href=url;a.download="modelsign-control-status.json";a.click();
  setTimeout(()=>URL.revokeObjectURL(url),1000);
});
window.addEventListener("pagehide",disconnect);

byId("previous").addEventListener("click",()=>action(async()=>{offset=Math.max(0,offset-25);await refresh();}));
byId("next").addEventListener("click",()=>action(async()=>{offset+=25;await refresh();}));
