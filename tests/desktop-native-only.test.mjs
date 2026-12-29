import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {spawnSync} from 'node:child_process';
import {createRequire} from 'node:module';
import vm from 'node:vm';
const require=createRequire(import.meta.url);
const {nativeStartupPolicy,canonicalWindowsPath}=require('../desktop/native-entry-policy.cjs');
const main=readFileSync(new URL('../desktop/main.cjs',import.meta.url),'utf8');
const policy=(args,platform='win32',nodeVersion='24.8.0',tty=false)=>
 nativeStartupPolicy(args,{platform,nodeVersion,tty});

function runEntrypoint(args,platform='win32'){
 const exits=[],dialogs=[],imports=[];
 const app={
  whenReady:()=>Promise.resolve(),
  exit:code=>exits.push(code),
  on:()=>{}
 };
 const dialog={showMessageBox:async o=>{dialogs.push(o);return {response:0}}};
 vm.runInNewContext(main,{
  require:name=>{
    imports.push(name);
    if(name==='electron')return {app,dialog};
    if(name==='./native-entry-policy.cjs')return {nativeStartupPolicy};
    throw Error('Unexpected runtime dependency: '+name);
  },
  process:{argv:args,platform,versions:{node:'24.8.0'},stderr:{isTTY:false}},
  console
 },{filename:'desktop/main.cjs'});
 return new Promise(resolve=>setImmediate(()=>resolve({exits,dialogs,imports})));
}
test('unconfigured Electron launch refuses Web site and quits without any browser renderer',async()=>{
 const r=await runEntrypoint(['QuanticMail.exe']);
 assert.deepEqual(r.exits,[2]);
 assert.equal(r.dialogs.length,1);
 assert.match(r.dialogs[0].message,/Web désactivé/);
 assert.equal(r.dialogs[0].noLink,true);
 assert.deepEqual(r.imports,['electron','./native-entry-policy.cjs']);
 assert.doesNotMatch(main,/\b(?:BrowserWindow|loadURL|loadFile|openExternal|MAIL_ORIGIN|PORTAL_ORIGIN)\b/);
});
test('URL passed as launch argument never restores remote application',async()=>{
 const r=await runEntrypoint(['QuanticMail.exe','https://quanticmail.onrender.com']);
 assert.deepEqual(r.exits,[2]);
 assert.equal(r.imports.includes('electron'),true);
});
test('conflicting and unpinned Windows bootstrap cannot reach broker or site',async()=>{
 const bin='C:\\Quantic Lab\\Vault.exe',dir='C:\\Quantic Lab\\private',pin='a'.repeat(64);
 const good=['QuanticMail.exe','--native-vault-windows-lab',bin,pin,dir];
 assert.deepEqual(policy(good),{mode:'windows-native-lab',binary:bin,binarySha256:pin,dir});
 for(const bad of [
  [...good,'--native-vault-lab'],
  [...good,'--native-vault-windows-lab'],
  [...good.slice(0,3),'WRONG',dir],
  [...good.slice(0,4),'\\\\remote\\share'],
  [...good.slice(0,4),'C:\\Quantic Lab\\..\\other'],
  [...good.slice(0,4),'C:\\Quantic Lab\\trailing.'],
  ['QuanticMail.exe','--native-vault-windows-lab',bin,pin],
 ]){
  assert.throws(()=>policy(bad),undefined,JSON.stringify(bad));
  const r=await runEntrypoint(bad);
  assert.deepEqual(r.exits,[1]);
  assert.equal(r.dialogs.length,1);
 }
 assert.throws(()=>policy(good,'linux'));
 assert.throws(()=>policy(good,'win32','22.0.0'));
 assert.ok(canonicalWindowsPath(bin));
 assert.equal(canonicalWindowsPath('https://example.com/key'),false);
});
test('Linux native entry requires local TTY and exact arguments',()=>{
 const good=['electron','--native-vault-lab'];
 assert.equal(policy(good,'linux','24.8.0',true).mode,'linux-native-lab');
 assert.throws(()=>policy(good,'linux','24.8.0',false));
 assert.throws(()=>policy([...good,'https://web.example'],'linux','24.8.0',true));
 assert.throws(()=>policy(good,'win32','24.8.0',true));
 assert.equal(policy(['QuanticMail.exe']).mode,'native-install-required');
});
test('obsolete Electron release path has no publisher permission and is blocked by default',()=>{
 const pkg=JSON.parse(readFileSync(new URL('../package.json',import.meta.url),'utf8'));
 assert.equal(pkg.scripts['desktop:dist'],'node scripts/refuse-legacy-electron-release.mjs');
 const workflow=readFileSync(new URL('../.github/workflows/desktop-release.yml',import.meta.url),'utf8');
 assert.match(workflow,/refuse-legacy-electron-release\.mjs/);
 assert.doesNotMatch(workflow,/gh release create|electron-builder|contents:\s*write/);
 const run=spawnSync(process.execPath,['scripts/refuse-legacy-electron-release.mjs'],{encoding:'utf8'});
 assert.equal(run.status,1);
 assert.match(run.stderr,/QUANTIC_NATIVE_ONLY/);
});
test('real native Windows Alpha installer uses pinned native GUI and explicit safe uninstallation',()=>{
 const nsi=readFileSync(new URL('../scripts/Quantic-Sillage-Alpha.nsi',import.meta.url),'utf8');
 const launcher=readFileSync(new URL('../scripts/Start-Windows-PQ-Lab.ps1',import.meta.url),'utf8');
 assert.match(nsi,/Quantic-Sillage-Launcher\.exe/);
 assert.match(nsi,/\$\{MANIFEST_PIN\} \$\{VAULT_PIN\}/);
 assert.match(nsi,/WriteUninstaller/);
 assert.match(nsi,/!include "\$\{UNINSTALL_NSH\}"/);
 assert.doesNotMatch(nsi,/Start-Windows-PQ-Lab\.ps1|powershell\.exe|https?:\/\//i);
 assert.match(launcher,/Test-Windows-PQ-Package\.ps1/);
 assert.match(launcher,/Get-FileHash/);
});
test('Hub installer updates version to version without touching private vaults',()=>{
 const nsi=readFileSync(new URL('../scripts/Quantic-Sillage-Alpha.nsi',import.meta.url),'utf8');
 const ci=readFileSync(new URL('../.github/workflows/native-vault-lab.yml',import.meta.url),'utf8');
 // Per-user Apps & features entry, removed only by the build it describes.
 assert.match(nsi,/!define UNINST_KEY "Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\QuanticSillageHub"/);
 assert.match(nsi,/RequestExecutionLevel user/);
 assert.doesNotMatch(nsi,/HKLM/);
 assert.match(nsi,/StrCmp \$3 "\$\{BUILD_ID\}" 0 keep_entry\s+DeleteRegKey HKCU "\$\{UNINST_KEY\}"/);
 // Older builds are retired only after the new one is complete, only inside
 // Alpha-* build folders, through their own inventory uninstaller.
 const code=nsi.split('\n').filter(l=>!l.trim().startsWith(';')).join('\n');
 const section=code.slice(code.indexOf('Section "Quantic Sillage laboratory"'),code.indexOf('Section "Uninstall"'));
 assert.ok(section.includes('Call RetireOlderBuilds'));
 assert.ok(section.indexOf('Call RetireOlderBuilds')>section.lastIndexOf('CreateShortCut'));
 assert.match(nsi,/FindFirst \$R0 \$R1 "\$LOCALAPPDATA\\QuanticSillage\\Alpha-\*"/);
 assert.match(nsi,/StrCmp \$R1 "Alpha-\$\{BUILD_ID\}" retire_next/);
 assert.match(nsi,/IntOp \$R4 \$R3 & 0x400/);
 assert.match(nsi,/ExecWait '"\$R2\\\$\{BUILD_UNINSTALLER\}" \/S _\?=\$R2' \$R5/);
 assert.match(nsi,/StrCmp \$R5 "0" 0 retire_keep/);
 // Never a recursive deletion and never the vault location.
 assert.doesNotMatch(code,/RMDir \/r|quantic-test-/);
 // CI proves the update on Windows, including vault integrity.
 assert.match(ci,/branches: \[main, "feat\/\*\*", "fix\/\*\*", "hub\/\*\*"\]/);
 assert.match(ci,/Verify Alpha update keeps the private vault and retires the older build/);
 assert.match(ci,/Private vault changed during update/);
});

test('retired URL navigation policy refuses both former domains and arbitrary deep links',()=>{
 const {MAIL_ORIGIN,PORTAL_ORIGIN,navigationTarget}=require('../desktop/navigation-policy.cjs');
 assert.equal(MAIL_ORIGIN,null);
 assert.equal(PORTAL_ORIGIN,null);
 for(const url of ['https://quanticmail.onrender.com','https://mediumorchid-badger-314305.hostingersite.com','https://quanticmail.onrender.com/mail','file:///C:/vault','http://localhost:3000',null,undefined]){
  assert.equal(navigationTarget(url),'deny');
 }
});

test('Hub first run asks the pseudonym in a native window and keeps passphrases out of PowerShell (HUB-V1 criterion 2)',()=>{
 const ps=readFileSync(new URL('../scripts/Quantic-Sillage-Alpha.ps1',import.meta.url),'utf8');
 const go=readFileSync(new URL('../labs/quantic-native/vault/identity_pseudonym.go',import.meta.url),'utf8');
 const first=readFileSync(new URL('../labs/quantic-native/vault/windows_gui_first_run.go',import.meta.url),'utf8');
 // No secret is ever typed in a terminal or a PowerShell text box.
 assert.doesNotMatch(ps,/Read-Host|AsSecureString|UseSystemPasswordChar|PasswordChar/);
 // Same pseudonym rule in PowerShell and Go, including the reserved names.
 const pattern=ps.match(/\$QuanticPseudonymPattern='([^']+)'/)[1];
 const psReserved=[...ps.match(/\$QuanticReservedPseudonyms=@\(([^)]*)\)/)[1].matchAll(/'([^']+)'/g)].map(m=>m[1]).sort();
 const goReserved=[...go.match(/reservedPseudonyms=map\[string\]bool\{([^}]*)\}/)[1].matchAll(/"([^"]+)":true/g)].map(m=>m[1]).sort();
 assert.deepEqual(psReserved,goReserved);
 const ok=s=>new RegExp(pattern).test(s)&&!psReserved.includes(s);
 for(const s of ['valentin','val.hern','quantic_fan','v42','abc','a'.repeat(32)])assert.ok(ok(s),s);
 for(const s of ['','ab','a'.repeat(33),'Valentin','val entin','..x','-val','val-','val.','val_','va..l','va.-l','été','val\\x','val/x','val"x','val~x','val@quantic','C:\\Temp','alpha','admin','quantic','support','test','root','operateur'])assert.ok(!ok(s),s);
 // The desktop create action asks the pseudonym first, then hands over to the
 // native helper, which asks both passphrases in its own windows.
 const action=ps.slice(ps.indexOf('$script:desktopCreateAction={'),ps.indexOf('$createIdentity.Add_Click($script:desktopCreateAction)'));
 assert.ok(action.indexOf('Read-QuanticPseudonym')>0);
 assert.ok(action.indexOf('Read-QuanticPseudonym')<action.indexOf('Invoke-LocalIdentity $true $parent $pseudonym'));
 assert.match(ps,/'--gui-create-local-identity'/);
 assert.match(ps,/\$r\.status -cne 'local-identity-created-not-enrolled'/);
 // Native side: pseudonym refused before any lock or dialog; passphrases only via native windows.
 const create=first.slice(first.indexOf('func createSyntheticGUIVault'),first.indexOf('func readSyntheticGUIProfile'));
 assert.ok(create.indexOf('validPseudonym(pseudonym)')<create.indexOf('winLockDirectory'));
 assert.ok(create.indexOf('winLockDirectory')<create.indexOf('winGUIApprove(question)'));
 assert.ok(create.indexOf('winGUIApprove(question)')<create.indexOf('guiNewPassword('));
 const dispatch=first.slice(first.indexOf('func winGUIFirstRun'));
 assert.ok(dispatch.indexOf('if !validPseudonym(args[3]){return portableRefusal}')<dispatch.indexOf('createSyntheticGUIVault(args[2],args[3])'));
 assert.match(first,/winGUIPassphrase\(/);
 assert.doesNotMatch(first,/os\.Stdin|bufio|fmt\.Scan/);
});

test('Hub first run: no "test" wording in the creation path and guided creation at the very first launch (HUB-V1 criterion 2)',()=>{
 const ps=readFileSync(new URL('../scripts/Quantic-Sillage-Alpha.ps1',import.meta.url),'utf8');
 const cred=readFileSync(new URL('../labs/quantic-native/vault/windows_gui_credentials.go',import.meta.url),'utf8');
 // Creation buttons, identity page and the native passphrase windows no longer say "test" / "laboratoire".
 assert.match(ps,/\$createIdentity\.Text='Creer mon Quantic ID'/);
 assert.match(ps,/Desktop-IdentityAction \$body 'Créer une identité' 'Créer mon Quantic ID local'/);
 const identityPage=ps.slice(ps.indexOf("'Identité' {"),ps.indexOf("'Messagerie' {"));
 assert.ok(identityPage.length>0);
 assert.doesNotMatch(identityPage,/de test|laboratoire|LABORATOIRE/);
 const create=ps.slice(ps.indexOf('$script:desktopCreateAction={'),ps.indexOf('$createIdentity.Add_Click($script:desktopCreateAction)'));
 assert.doesNotMatch(create,/de test|laboratoire/i);
 assert.doesNotMatch(cred,/Alpha Test|coffre de laboratoire/);
 // First launch: only when no local identity exists, once (marker outside every Alpha-* build folder),
 // then the same guided action as the button (pseudonym first, passphrases in native windows).
 const fr=ps.slice(ps.indexOf('function Test-QuanticFirstRun'),ps.indexOf("$form.Add_Shown({$firstRunTimer.Start()})"));
 assert.match(fr,/'QuanticSillage\\hub-first-run\.done'/);
 assert.ok(fr.indexOf('Test-Path -LiteralPath $marker')<fr.indexOf("Invoke-SyntheticHelper 'list' $base"));
 assert.match(fr,/catch\{return \$false\}/);
 assert.match(fr,/return \(\$items\.Count -eq 0\)/);
 assert.match(fr,/if\(Test-QuanticFirstRun\)\{Show-DesktopPage 'Identité';Update-DesktopLayout;& \$script:desktopCreateAction\}/);
 assert.doesNotMatch(fr,/Alpha-/);
});

test('Hub vault: delete an encrypted document for real, confirmed by the native vault, and no "test" wording on the vault page (HUB-V1 criterion 3)',()=>{
 // Windows checkouts may use CRLF: anchors below rely on \n.
 const ps=readFileSync(new URL('../scripts/Quantic-Sillage-Alpha.ps1',import.meta.url),'utf8').replace(/\r\n/g,'\n');
 const go=readFileSync(new URL('../labs/quantic-native/vault/windows_document_custody.go',import.meta.url),'utf8').replace(/\r\n/g,'\n');
 const prov=readFileSync(new URL('../labs/quantic-native/vault/windows_provision.go',import.meta.url),'utf8').replace(/\r\n/g,'\n');
 // Desktop: a Supprimer button wired to the session "delete" operation, expecting the native "deleted" status.
 assert.match(ps,/Desktop-Button \$panel 'Supprimer' 'doc-delete'/);
 assert.match(ps,/'doc-delete' \{Start-DesktopDocument 'delete';return\}/);
 assert.match(ps,/'delete'\{'deleted'\}/);
 const del=ps.slice(ps.indexOf("   'delete' {"),ps.indexOf("'Action non confirmée : accès, chemin ou limites du coffre."));
 assert.ok(del.length>0);
 assert.ok(del.indexOf("MessageBox]::Show")<del.indexOf("Invoke-DesktopDocument 'delete'"));
 assert.doesNotMatch(del,/Remove-Item|\.Delete\(|del /);
 // The vault page and its home card no longer say "test" / "laboratoire".
 const page=ps.slice(ps.indexOf("  'Coffre-fort' {"),ps.indexOf("  'Protection' {"));
 assert.ok(page.length>0);
 assert.doesNotMatch(page,/de test|laboratoire/i);
 assert.doesNotMatch(ps,/documents chiffrés de test|édition de test|fichiers de test|identité (locale )?de laboratoire/);
 // Native: delete is in session scope, authenticates before asking, and removes only the authenticated handle.
 assert.match(go,/case "delete":op="--gui-document-delete-lab"/);
 assert.match(prov,/"--gui-document-delete-lab"\)\{return true,windowsDocumentCLI\(args\)\}/);
 const exec=go.slice(go.indexOf('case "--gui-document-delete-lab":\n  //'),go.indexOf('return json.NewEncoder(out).Encode(map[string]any{"labOnly":true,"status":"deleted"})'));
 assert.ok(exec.length>0);
 assert.ok(exec.indexOf('readDocument(')<exec.indexOf('approve(op)'));
 assert.ok(exec.indexOf('approve(op)')<exec.indexOf('deleteDocument('));
 const fn=go.slice(go.indexOf('func deleteDocument('),go.indexOf('func windowsDocumentCLI('));
 assert.ok(fn.indexOf('openDocument(')>0&&fn.indexOf('openDocument(')<fn.indexOf('documentSetFileInformation.Call('));
 assert.match(fn,/openReparsePoint/);
 assert.match(fn,/NumberOfLinks!=1/);
 assert.doesNotMatch(fn,/os\.Remove|RemoveAll|DeleteFile\(/);
 assert.doesNotMatch(del+page+fn,/inviolable|certifi|brevet/i);
});

test('Hub protection: every local check that cannot be read says "indisponible", only a fresh Sentinel signal reads as active (HUB-V1 criterion 4)',()=>{
 const ps=readFileSync(new URL('../scripts/Quantic-Sillage-Alpha.ps1',import.meta.url),'utf8').replace(/\r\n/g,'\n');
 const fn=ps.slice(ps.indexOf('function Get-DesktopProtectionText('),ps.indexOf('function Refresh-DesktopProtection {'));
 assert.ok(fn.length>0);
 assert.match(fn,/'absent' \{'Sentinel non installé · vérification indisponible'\}/);
 assert.match(fn,/default \{'Vérification indisponible'\}/);
 // "actifs" appears only in the fresh branch; the detail claims signaled backups only when fresh.
 assert.equal((fn.match(/actif/g)||[]).length,1);
 assert.match(fn,/'fresh' \{'Verrous signalés actifs'\}/);
 assert.match(fn,/if\(\$state -eq 'fresh'\)\{\n  \('\{0\} sauvegarde/);
 // The page refreshes through this single mapping and starts as unavailable, never as a reassuring state.
 const refresh=ps.slice(ps.indexOf('function Refresh-DesktopProtection {'),ps.indexOf('function Test-DesktopProtectionText {'));
 assert.match(refresh,/Get-DesktopProtectionText \(\[string\]\$r\.State\) \(\[int\]\$r\.Count\)/);
 assert.doesNotMatch(refresh,/switch/);
 const page=ps.slice(ps.indexOf("  'Protection' {"),ps.indexOf("  'Paramètres' {"));
 assert.match(page,/Desktop-Label \$panel 'Vérification indisponible'/);
 assert.match(page,/'Diagnostic antivirus complet indisponible dans le Hub\.'/);
 // Any read error in the Sentinel reader falls back to an unavailable state.
 const reader=ps.slice(ps.indexOf('function Read-DesktopSentinelState {'),ps.indexOf('function Invoke-DesktopSentinelEngine('));
 assert.match(reader,/catch\{return @\{State='unknown';Count=0\}\}/);
 // The PowerShell self-test exercises the mapping.
 assert.match(ps,/  Test-DesktopSentinelReadOnly\n  Test-DesktopProtectionText\n/);
 assert.doesNotMatch(fn+page,/inviolable|certifié|breveté/i);
});

test('Hub settings: encrypted vault backup and restore buttons call the native vault only, version and about are real (HUB-V1 criterion 5)',()=>{
 const ps=readFileSync(new URL('../scripts/Quantic-Sillage-Alpha.ps1',import.meta.url),'utf8').replace(/\r\n/g,'\n');
 const page=ps.slice(ps.indexOf("  'Paramètres' {"),ps.indexOf('function Initialize-Desktop {'));
 assert.match(page,/Desktop-BackupRow \$body 399/);
 assert.match(page,/'À propos' \(Get-DesktopAboutText \(Get-DesktopHubVersion\) \$TrustedBinarySha256\)/);
 assert.doesNotMatch(page,/Alpha privée non certifiée/);
 const row=ps.slice(ps.indexOf('function Desktop-BackupRow('),ps.indexOf('function Test-DesktopVaultBackupText {'));
 assert.match(row,/'Sauvegarder','vault-backup'/);
 assert.match(row,/'Restaurer','vault-restore'/);
 assert.match(ps,/'vault-backup' \{Start-DesktopVaultBackup;return\}/);
 assert.match(ps,/'vault-restore' \{Start-DesktopVaultRestore;return\}/);
 const inv=ps.slice(ps.indexOf('function Invoke-DesktopVaultBackup('),ps.indexOf('function Choose-DesktopVaultIdentity {'));
 // Paths and archive checked, then the pinned native binary, before any process starts.
 assert.ok(inv.indexOf('Test-DesktopLocalPath')<inv.indexOf('Get-FileHash'));
 assert.ok(inv.indexOf('-ine $TrustedBinarySha256')<inv.indexOf('$p.Start()'));
 assert.match(inv,/'--gui-vault-backup'/);
 assert.match(inv,/'--gui-vault-restore-identity'/);
 assert.match(inv,/'\^\(backup\|restore-identity\)\$'/);
 assert.match(inv,/EnvironmentVariables\.Clear\(\)/);
 assert.match(inv,/'vault-backup-written'/);
 assert.match(inv,/'\^\(vault-restored-as-identity\|vault-identity-already-present\)\$'/);
 assert.match(inv,/\[Regex\]::Escape\(\$target\)\+'\\\\quantic-test-\[0-9a-f\]\{16\}\$'/);
 // The backup passphrase never passes through PowerShell.
 const all=ps.slice(ps.indexOf('# HUB-V1 criterion 5'),ps.indexOf('function Desktop-Section('));
 assert.doesNotMatch(all,/Read-Host|PasswordChar|UseSystemPasswordChar|SecureString|StandardInput/);
 // Restore goes to the registry folder of the identity (named by the native vault),
 // so the Hub lists it again; an identity already present is reported, never replaced; no deletion.
 const restore=ps.slice(ps.indexOf('function Start-DesktopVaultRestore {'),ps.indexOf('function Desktop-BackupRow('));
 assert.match(restore,/\$target=\[Environment\]::GetFolderPath\('LocalApplicationData'\)\n  \$r=Invoke-DesktopVaultBackup 'restore-identity' \$archive \$target/);
 assert.ok(restore.indexOf("'vault-identity-already-present'")<restore.indexOf('$script:latestSyntheticDirectory=$null'));
 assert.doesNotMatch(restore,/n''apparaît pas encore/);
 assert.doesNotMatch(all,/Remove-Item|RemoveAll|\.Delete\(/);
 // The open document session is closed before a backup copies the vault.
 const backup=ps.slice(ps.indexOf('function Start-DesktopVaultBackup {'),ps.indexOf('function Start-DesktopVaultRestore {'));
 assert.ok(backup.indexOf('Close-DesktopDocumentSession')<backup.indexOf("Invoke-DesktopVaultBackup 'backup'"));
 // The PowerShell self-test exercises version, about text and refusals.
 assert.match(ps,/  Test-DesktopProtectionText\n  Test-DesktopVaultBackupText\n/);
 assert.doesNotMatch(all+page,/inviolable|certifié|breveté/i);
});

test('Hub Messagerie and Paiements are marked « Bientôt » with no fictitious content and no button (HUB-V1 criterion 6)',()=>{
 // Windows checkouts may use CRLF: anchors below rely on \n.
 const ps=readFileSync(new URL('../scripts/Quantic-Sillage-Alpha.ps1',import.meta.url),'utf8').replace(/\r\n/g,'\n');
 const pages=ps.slice(ps.indexOf("  'Messagerie' {"),ps.indexOf("  'Coffre-fort' {\n   $lead=Desktop-Label $body 'Vos documents chiffrés"));
 assert.ok(pages.length>0);
 assert.match(pages,/Desktop-ComingSoon \$body 'Messagerie sécurisée' 0xE715 /);
 assert.match(pages,/Desktop-ComingSoon \$body 'Paiements' 0xE8C7 /);
 // No button, input or list on these pages, and nothing that looks like real or demo data.
 assert.doesNotMatch(pages,/Desktop-Button|Desktop-Section|TextBox|ComboBox|ListView|desktopMail|desktopPay/);
 assert.doesNotMatch(pages,/fictif|fictive|démonstration|Simuler|unités|Solde du|Boîte de réception/);
 const soon=ps.slice(ps.indexOf('function Desktop-ComingSoon('),ps.indexOf('function Get-DesktopControlsDeep('));
 assert.match(soon,/'Bientôt'/);
 assert.doesNotMatch(soon,/Desktop-Button|Add_Click|TextBox|ComboBox/);
 // Home cards announce « Bientôt » and only navigate to the page that says so.
 assert.match(ps,/Desktop-HomeCard \$body 'Messagerie' 'Bientôt · pas encore disponible\.' 'En savoir plus' 'Messagerie' /);
 assert.match(ps,/Desktop-HomeCard \$body 'Paiements' 'Bientôt · pas encore disponible\.' 'En savoir plus' 'Paiements' /);
 assert.doesNotMatch(ps,/'Simulation sans argent réel\.'/);
 // The Windows self-test walks the rendered controls of both pages.
 assert.match(ps,/  Test-DesktopComingSoonPages\n  Test-DesktopProductTexts\n  Close-DesktopDocumentSession\n/);
 assert.doesNotMatch(soon,/inviolable|certifié|breveté/i);
});

test('Hub pages for functions 1 to 5 and the window frame carry no « laboratoire / test » wording and no forbidden word (HUB-V1 criterion 8)',()=>{
 const ps=readFileSync(new URL('../scripts/Quantic-Sillage-Alpha.ps1',import.meta.url),'utf8').replace(/\r\n/g,'\n');
 const pages=ps.slice(ps.indexOf("  'Accueil' {"),ps.indexOf(" $script:desktopPages=@("));
 const soon=pages.slice(pages.indexOf("  'Messagerie' {"),pages.indexOf("  'Coffre-fort' {"));
 const real=pages.replace(soon,'');
 const literals=[...real.matchAll(/'([^'\n]*)'/g)].map(m=>m[1]).join(' | ');
 assert.doesNotMatch(literals,/laboratoire|\bde\s+test\b/i);
 assert.doesNotMatch(literals,/inviolable|certifié|breveté/i);
 const frame=ps.slice(ps.indexOf(" $script:desktopPages=@("),ps.indexOf(" $scroll=New-Object Windows.Forms.Panel"));
 assert.match(frame,/\$state=Desktop-Label \$header 'Espace local sur ce PC' /);
 assert.match(frame,/\$notice\.Text='Tout reste sur ce PC\. Aucun compte en ligne, aucune migration\.'/);
 assert.doesNotMatch(frame,/Édition de test|Identités de test/);
 // The Windows self-test renders each page and the frame and refuses that wording.
 const fn=ps.slice(ps.indexOf('function Test-DesktopProductTexts {'),ps.indexOf('function Show-DesktopPage('));
 for(const page of ['Accueil','Identité','Coffre-fort','Protection','Paramètres']) assert.ok(fn.includes("'"+page+"'"),page);
 assert.match(fn,/Get-DesktopControlsDeep \$script:desktopBody/);
 assert.match(fn,/desktopState,\$script:desktopFooter,\$script:desktopAlpha/);
});

test('Hub messages reached from Identité, Coffre-fort and Paramètres carry no « laboratoire / test » wording (HUB-V1 criterion 8)',()=>{
 const ps=readFileSync(new URL('../scripts/Quantic-Sillage-Alpha.ps1',import.meta.url),'utf8').replace(/\r\n/g,'\n');
 const cut=(a,b)=>{const i=ps.indexOf(a),j=ps.indexOf(b,i+1);assert.ok(i>=0&&j>i,a);return ps.slice(i,j);};
 const reached=[
  cut('function Choose-SyntheticDirectory {','function Show-SyntheticContactGuide {'),
  cut('$script:desktopContactAction={','$contactGuide.Add_Click('),
  cut('$script:desktopCreateAction={','$createIdentity.Add_Click('),
  cut('$script:desktopOpenAction={','$openIdentity.Add_Click('),
  cut('function Choose-DesktopEnrollment {','function Start-DesktopReceipt('),
  cut('function Get-DesktopHubVersion(','function Desktop-BackupRow('),
 ].join('\n');
 const literals=[...reached.matchAll(/'([^'\n]*)'/g)].map(m=>m[1]).join(' | ');
 assert.doesNotMatch(literals,/laboratoire|\bde\s+test\b|fictif|fictive/i);
 assert.doesNotMatch(literals,/inviolable|certifié|breveté/i);
 assert.match(ps,/throw 'Aucun Quantic ID local retrouve\. Creez d abord votre Quantic ID dans Identite\.'/);
});

test('Hub home is a 3 x 2 service grid and every page action is reachable with Tab (HUB-V1 criterion 7)',()=>{
 const ps=readFileSync(new URL('../scripts/Quantic-Sillage-Alpha.ps1',import.meta.url),'utf8').replace(/\r\n/g,'\n');
 const grid=ps.slice(ps.indexOf('function Test-DesktopHomeGrid {'),ps.indexOf('function Test-DesktopKeyboardReach {'));
 assert.match(grid,/\$cards\.Count -ne 6/);
 assert.match(grid,/Count -ne 3 -or .*Count -ne 2\)\{throw 'Home cards not in a 3 x 2 grid'\}/);
 assert.match(grid,/-notin \$script:desktopPages/);
 assert.match(grid,/État de l'espace/);
 const keys=ps.slice(ps.indexOf('function Test-DesktopKeyboardReach {'),ps.indexOf('function Show-DesktopPage('));
 assert.match(keys,/foreach\(\$page in \$script:desktopPages\)/);
 assert.match(keys,/SelectNextControl/);
 assert.match(keys,/Button unreachable with Tab/);
 // Moving focus only: the keyboard check must never press or invoke an action.
 assert.doesNotMatch(keys,/PerformClick|Invoke-DesktopAction|SendKeys/);
 // Both checks run in the Windows self-test, on the shown window.
 const shown=ps.slice(ps.indexOf('  $form.Show()\n  try{'),ps.indexOf('   $captureEnabled='));
 assert.match(shown,/Test-DesktopHomeGrid\n\s+Test-DesktopKeyboardReach/);
});

test('Every visible label and button text fits its area on the shown window (HUB-V1 criterion 7)',()=>{
 const ps=readFileSync(new URL('../scripts/Quantic-Sillage-Alpha.ps1',import.meta.url),'utf8').replace(/\r\n/g,'\n');
 const fit=ps.slice(ps.indexOf('function Test-DesktopTextFit('),ps.indexOf('function Show-DesktopPage('));
 assert.ok(fit.length>100,'Test-DesktopTextFit missing');
 // Real GDI measurement with word wrapping, on page, header and sidebar controls.
 assert.match(fit,/\[Windows\.Forms\.TextRenderer\]::MeasureText/);
 assert.match(fit,/WordBreak/);
 assert.match(fit,/desktopBody[\s\S]*desktopHeader[\s\S]*desktopSidebar/);
 assert.match(fit,/\$need\.Height -gt \(\$height\+1\) -or \(-not \$graphic -and \$need\.Width -gt \(\$width\+1\)\)/);
 // Only single-glyph icon tiles skip the width check; their height is still checked.
 assert.match(fit,/\$graphic=\(\$c\.AccessibleRole -eq \[Windows\.Forms\.AccessibleRole\]::Graphic\)/);
 // A measurement check only: it must never rewrite texts, fonts or sizes to pass.
 assert.doesNotMatch(fit,/\.Text\s*=|\.Font\s*=|SetBounds|\.Width\s*=|\.Height\s*=|PerformClick|Invoke-DesktopAction/);
 // Runs for every page at every requested size, and any truncation fails the self-test.
 const loop=ps.slice(ps.indexOf('   foreach($size in @(@(1160,810)'),ps.indexOf('   $area=[Windows.Forms.Screen]::PrimaryScreen.WorkingArea'));
 assert.match(loop,/Test-DesktopControlBounds \$script:desktopBody \$page\n\s+Test-DesktopTextFit \$page/);
 assert.match(loop,/throw \('Truncated text: '/);
});

test('Icon tiles stay square and clear of their neighbours at every window size (HUB-V1 criterion 7)',()=>{
 const ps=readFileSync(new URL('../scripts/Quantic-Sillage-Alpha.ps1',import.meta.url),'utf8').replace(/\r\n/g,'\n');
 const tiles=ps.slice(ps.indexOf('function Test-DesktopIconTiles('),ps.indexOf('function Show-DesktopPage('));
 assert.ok(tiles.length>100,'Test-DesktopIconTiles missing');
 assert.match(tiles,/AccessibleRole\]::Graphic/);
 assert.match(tiles,/\[Math\]::Abs\(\$c\.Width-\$c\.Height\) -gt 1/);
 assert.match(tiles,/IntersectsWith/);
 // A measurement check only: it must never resize or move controls to pass.
 assert.doesNotMatch(tiles,/SetBounds|\.Width\s*=|\.Height\s*=|\.Left\s*=|\.Top\s*=|PerformClick|Invoke-DesktopAction/);
 const loop=ps.slice(ps.indexOf('   foreach($size in @(@(1160,810)'),ps.indexOf('   $area=[Windows.Forms.Screen]::PrimaryScreen.WorkingArea'));
 assert.match(loop,/Test-DesktopTextFit \$page .*\n\s+Test-DesktopIconTiles \$page/);
 assert.match(loop,/throw \('Icon tiles: '/);
 // Page scaling keeps icon tiles at their designed size instead of stretching their width.
 const resize=ps.slice(ps.indexOf('function Resize-DesktopPage('),ps.indexOf('function Update-DesktopLayout {'));
 assert.match(resize,/AccessibleRole -eq \[Windows\.Forms\.AccessibleRole\]::Graphic/);
});

test('Visible text keeps WCAG 2.1 AA contrast against its real background (HUB-V1 criterion 7)',()=>{
 const ps=readFileSync(new URL('../scripts/Quantic-Sillage-Alpha.ps1',import.meta.url),'utf8').replace(/\r\n/g,'\n');
 const lum=ps.slice(ps.indexOf('function Get-DesktopLuminance('),ps.indexOf('function Test-DesktopTextContrast('));
 // sRGB relative luminance as defined by WCAG 2.1.
 assert.match(lum,/0\.03928/);assert.match(lum,/12\.92/);assert.match(lum,/\(\$x\+0\.055\)\/1\.055,2\.4/);
 assert.match(lum,/0\.2126\*\$l\[0\]\+0\.7152\*\$l\[1\]\+0\.0722\*\$l\[2\]/);
 const fn=ps.slice(ps.indexOf('function Test-DesktopTextContrast('),ps.indexOf('function Show-DesktopPage('));
 assert.ok(fn.length>100,'Test-DesktopTextContrast missing');
 assert.match(fn,/desktopBody[\s\S]*desktopHeader[\s\S]*desktopSidebar/);
 assert.match(fn,/\(\[Math\]::Max\(\$a,\$b\)\+0\.05\)\/\(\[Math\]::Min\(\$a,\$b\)\+0\.05\)/);
 assert.match(fn,/\$min=if\(\$large\)\{3\.0\}else\{4\.5\}/);
 // Background = first opaque colour up the parent chain; image backgrounds are reported, never assumed.
 assert.match(fn,/BackColor\.A -eq 255/);assert.match(fn,/BackgroundImage/);assert.match(fn,/desktopContrastUnmeasured\.Add/);
 // A measurement check only: it must never recolour, resize or trigger anything to pass.
 assert.doesNotMatch(fn,/\.ForeColor\s*=|\.BackColor\s*=|\.Text\s*=|\.Font\s*=|SetBounds|PerformClick|Invoke-DesktopAction/);
 const loop=ps.slice(ps.indexOf('   foreach($size in @(@(1160,810)'),ps.indexOf('   $area=[Windows.Forms.Screen]::PrimaryScreen.WorkingArea'));
 assert.match(loop,/Test-DesktopIconTiles \$page .*\n\s+Test-DesktopTextContrast \$page/);
 assert.match(loop,/throw \('Text contrast: '/);
 // The check must not pass vacuously.
 assert.match(loop,/throw 'Text contrast: nothing measured'/);
});

test('Neighbouring controls never overlap and every page button scrolls fully into view (HUB-V1 criterion 7)',()=>{
 const ps=readFileSync(new URL('../scripts/Quantic-Sillage-Alpha.ps1',import.meta.url),'utf8').replace(/\r\n/g,'\n');
 const fn=ps.slice(ps.indexOf('function Test-DesktopOverlapAndReach('),ps.indexOf('function Get-DesktopLuminance('));
 assert.ok(fn.length>100,'Test-DesktopOverlapAndReach missing');
 assert.match(fn,/desktopBody,\$script:desktopHeader,\$script:desktopSidebar/);
 assert.match(fn,/\[Drawing\.Rectangle\]::Intersect/);
 assert.match(fn,/ScrollControlIntoView/);
 assert.match(fn,/ClientRectangle\.Contains\(\$seen\)/);
 // Scrolling only: it must never resize, move, recolour, retext or trigger anything to pass.
 assert.doesNotMatch(fn,/SetBounds|\.Width\s*=|\.Height\s*=|\.Left\s*=|\.Top\s*=|\.Text\s*=|\.ForeColor\s*=|\.BackColor\s*=|PerformClick|Invoke-DesktopAction/);
 const loop=ps.slice(ps.indexOf('   foreach($size in @(@(1160,810)'),ps.indexOf('   $area=[Windows.Forms.Screen]::PrimaryScreen.WorkingArea'));
 assert.match(loop,/Test-DesktopTextContrast \$page .*\n\s+Test-DesktopOverlapAndReach \$page/);
 assert.match(loop,/throw \('Control overlap: '/);
 assert.match(loop,/throw \('Button reach: '/);
 assert.match(loop,/throw 'Button reach: nothing measured'/);
});
