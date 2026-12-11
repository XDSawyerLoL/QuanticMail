# Quantic Sillage Hub — v1 « produit fini » (Windows)

Décision de Valentin, 9 décembre 2026 : le Hub à finir est **l'application Windows** qui réunit les produits Quantic dans une seule fenêtre, Quantic ID en premier.
Point de départ : branche `integration/quantic-sillage-native-20261126` (PR #120) — interface Windows Forms à 7 pages (`scripts/Quantic-Sillage-Alpha.ps1`), coffre Go/OpenSSL, installateur NSIS par utilisateur. Aujourd'hui tout y est en **mode laboratoire** (« identité de test », « documents de test », secrets saisis en terminal).

Branche de travail : `hub/v1-fini-20261209`. Jamais de fusion vers `main`, jamais de release publique sans accord explicite de Valentin.

## Ce que veut dire « fini » pour la v1

La v1 couvre ce qui peut fonctionner **en local, sans serveur**. Messagerie et Paiements dépendent de relais et de témoins réseau non audités : ils restent visibles mais marqués « Bientôt » en v1, sans faux contenu.

| # | Critère | État au 9/12 |
|---|---------|--------------|
| 1 | **Installation** : un seul installateur `.exe`, sans droits administrateur, désinstallation propre, mise à jour d'une version à l'autre **sans perdre le coffre** | **Fait (CI)** le 9/12, commit 2bac533 : CI Windows verte, étape « Verify Alpha update keeps the private vault and retires the older build » (run 48400984676). L'essai réel sur le PC de Valentin reste à faire (critère 9) |
| 2 | **Premier lancement** : parcours guidé qui crée **mon** Quantic ID (plus « de test »), phrase secrète saisie dans une fenêtre native (jamais dans un terminal) | **En cours** (10/12, commit 879c840, CI verte) : pseudonyme choisi dans une fenêtre native « Bienvenue », adresse `pseudonyme~<aléatoire>@quantic`, les deux phrases secrètes uniquement dans les fenêtres natives du coffre. 11/12 (commit 2dc6f12) : textes « de test » retirés du parcours de création et des fenêtres natives des phrases secrètes ; création guidée ouverte d'elle-même au tout premier lancement s'il n'existe aucun Quantic ID local. CI verte sur 9b655e3 (native-vault-lab https://github.com/XDSawyerLoL/QuanticMail/actions/runs/48805885611, windows-alpha-native-ui https://github.com/XDSawyerLoL/QuanticMail/actions/runs/48805892460, native-only-desktop https://github.com/XDSawyerLoL/QuanticMail/actions/runs/48805892388). Reste : essai réel sur le PC de Valentin (critère 9) |
| 3 | **Coffre-fort** : ajouter, ouvrir, exporter et supprimer un document chiffré, pour de vrai | Partiel : coffre documentaire « édition de test » |
| 4 | **Protection** : vérifications locales réelles (Sentinel) ; tout test non disponible affiche « indisponible » | À vérifier sur le PC de Valentin |
| 5 | **Paramètres** : sauvegarde chiffrée du coffre et restauration, version, à propos | À faire |
| 6 | **Messagerie / Paiements** : cartes « Bientôt », aucune donnée fictive, aucun bouton qui ne fait rien | À faire |
| 7 | **Accueil et visuel** conformes à la maquette validée (`docs/DESKTOP_VISUAL_ACCEPTANCE.md`) | Non approuvé visuellement |
| 8 | **Textes** : plus aucune mention « laboratoire / test » sur les fonctions 1 à 5 une fois réelles ; jamais « inviolable », « certifié » ni « breveté » | À faire |
| 9 | **Preuves** : CI Windows verte sur la branche + essai réel sur le PC de Valentin (installation, création d'identité, coffre, désinstallation) avec captures | À faire |

Hors v1 (à décider plus tard) : signature Authenticode de l'installateur (payante, ou gratuite via un programme pour logiciels libres — à vérifier), Messagerie et Paiements réels, Linux.

## Règles de travail

- Une seule tâche du tableau à la fois, la plus haute non terminée ; elle n'est cochée « Fait » qu'avec une preuve (test, CI ou capture), notée ici avec la date et le commit.
- Ne jamais affaiblir le coffre (chiffrement, ACL, vérification des empreintes) pour faire « marcher » une fonction.
- Aucune donnée inventée dans l'interface.

## Journal

- 2026-12-09 : tableau créé à partir de l'état de la branche d'intégration (ad68281).
- 2026-12-09 (soir) — critère 1, mise à jour d'une version à l'autre :
  - `scripts/Quantic-Sillage-Alpha.nsi` : après une installation complète, l'installateur retire les anciens dossiers `Alpha-*` en lançant **leur propre** désinstallateur (inventaire explicite, jamais de suppression récursive). Une ancienne version est gardée telle quelle si son désinstallateur refuse (par exemple Sentinel encore actif) ou si son dossier est un lien (junction). Le coffre (`%LOCALAPPDATA%\quantic-test-*`) est hors de tout dossier de version et n'est jamais touché.
  - Entrée « Applications et fonctionnalités » par utilisateur (HKCU, sans droits administrateur) ; la désinstallation ne la supprime que si elle décrit sa propre version.
  - Réinstaller **la même** version reste refusé (comportement inchangé, déjà testé en CI).
  - Preuves à ce stade : `node --test tests/desktop-native-only.test.mjs` → 8/8 (nouveau test « Hub installer updates version to version… », vérifié en le cassant volontairement : il échoue si l'appel de mise à jour ou le contrôle du code de retour disparaît) ; compilation NSIS 3.09 locale sans erreur.
  - CI : nouvelle étape Windows « Verify Alpha update keeps the private vault and retires the older build » dans `native-vault-lab.yml` (installe la version A, crée un coffre de test, installe la version B, vérifie que A est retirée, raccourcis et entrée Windows à jour, empreinte du coffre identique, puis désinstalle B). Le workflow se déclenche désormais aussi sur `hub/**`.
  - CI Windows verte sur 2bac533 : job `native-windows-pq-provider` (https://github.com/XDSawyerLoL/QuanticMail/actions/runs/48400984676/job/148650311071) — étapes d'installation, de désinstallation sûre et de **mise à jour A → B** toutes réussies ; jobs `native-linux-pq`, `native-windows-entry`, `native-only-entry`, `windows-native-winform` verts aussi.
  - Critère 1 marqué **« Fait (CI) »**. L'essai réel sur le PC de Valentin (installer une version, puis la suivante, puis ouvrir son coffre) est suivi au critère 9.
- 2026-12-10 (soir) — critère 2, premier lancement :
  - Constat : les phrases secrètes de la création d'identité passaient **déjà** par des fenêtres natives de `Vault-PQ-lab.exe` (jamais par PowerShell ni un terminal) ; ce qui manquait était un Quantic ID **à soi** (adresse imposée `alpha~…`).
  - `scripts/Quantic-Sillage-Alpha.ps1` : fenêtre native « Quantic ID | Bienvenue » (étape 1 sur 3) où la personne choisit son pseudonyme ; le bouton « Continuer » ne s'active que pour un pseudonyme valide ; message final « Votre Quantic ID local est créé… Aucun compte en ligne ».
  - `labs/quantic-native/vault/identity_pseudonym.go` (nouveau) et `windows_gui_first_run.go` : commande `--gui-create-local-identity <dossier> <pseudonyme>` ; pseudonyme vérifié **avant** tout verrou, dialogue ou génération de clé ; 3 à 32 caractères `a-z 0-9 . _ -`, jamais deux séparateurs de suite ; noms réservés refusés (alpha, admin, quantic, support, test…) ; adresse `pseudonyme~<128 bits aléatoires>@quantic`, donc deux personnes au même pseudonyme n'ont jamais la même adresse. Le registre des coffres garde le lien adresse ↔ dossier (ancien `alpha` ou pseudonyme valide). Chiffrement, ACL et vérification des empreintes inchangés ; l'ancienne commande de laboratoire reste.
  - Preuves : `go test ./...` (dont 3 nouveaux tests de pseudonyme et 1 de lien adresse ↔ dossier) ; `node --test tests/desktop-native-only.test.mjs` → 9/9 (nouveau test : même règle en PowerShell et en Go, pseudonyme demandé avant l'appel natif, aucun `Read-Host` ni champ mot de passe PowerShell ; vérifié en le cassant volontairement) ; autotest PowerShell étendu au pseudonyme.
  - CI verte sur 879c840 : `native-windows-pq-provider` (36/36 étapes, dont compilation Windows PQ réelle et le nouveau test `TestLocalIdentityGUICommandRefusesBadPseudonymWithoutDialogs`) https://github.com/XDSawyerLoL/QuanticMail/actions/runs/48620475664/job/149417036954 ; `windows-native-winform` (analyse + autotest PowerShell) https://github.com/XDSawyerLoL/QuanticMail/actions/runs/48620486993/job/149417075891 ; `native-linux-pq`, `native-only-entry`, `native-windows-entry` verts.
  - Critère 2 **pas encore « Fait »** : textes « de test » du parcours à remplacer (avec le critère 8), ouverture automatique au premier lancement, essai réel (critère 9).
- 2026-12-11 — critère 2, textes et premier lancement :
  - `scripts/Quantic-Sillage-Alpha.ps1` : boutons « Creer mon Quantic ID » et « Créer mon Quantic ID local », page Identité sans « laboratoire ». Au tout premier lancement, `Test-QuanticFirstRun` lit le registre des coffres ; s'il est vide, la page Identité s'ouvre et la création guidée démarre (même action que le bouton). Marqueur `%LOCALAPPDATA%\QuanticSillage\hub-first-run.done`, hors des dossiers `Alpha-*` ; registre illisible : rien n'est marqué.
  - `labs/quantic-native/vault/windows_gui_credentials.go` : fenêtres natives des phrases secrètes titrées « Quantic Sillage - Quantic ID » ; les parcours de laboratoire gardent leur avertissement « FICTIVE » dans leur message.
  - Preuves : `node --test tests/desktop-native-only.test.mjs` → 10/10 (nouveau test, échoue sur l'ancien code) ; analyse PowerShell sans erreur ; logique du premier lancement vérifiée sur 3 cas (aucune identité, identité existante, registre illisible). CI verte sur 9b655e3 (inventaire des sources mis à jour).
