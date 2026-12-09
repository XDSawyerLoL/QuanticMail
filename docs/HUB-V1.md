# Quantic Sillage Hub — v1 « produit fini » (Windows)

Décision de Valentin, 9 décembre 2026 : le Hub à finir est **l'application Windows** qui réunit les produits Quantic dans une seule fenêtre, Quantic ID en premier.
Point de départ : branche `integration/quantic-sillage-native-20261126` (PR #120) — interface Windows Forms à 7 pages (`scripts/Quantic-Sillage-Alpha.ps1`), coffre Go/OpenSSL, installateur NSIS par utilisateur. Aujourd'hui tout y est en **mode laboratoire** (« identité de test », « documents de test », secrets saisis en terminal).

Branche de travail : `hub/v1-fini-20261209`. Jamais de fusion vers `main`, jamais de release publique sans accord explicite de Valentin.

## Ce que veut dire « fini » pour la v1

La v1 couvre ce qui peut fonctionner **en local, sans serveur**. Messagerie et Paiements dépendent de relais et de témoins réseau non audités : ils restent visibles mais marqués « Bientôt » en v1, sans faux contenu.

| # | Critère | État au 9/12 |
|---|---------|--------------|
| 1 | **Installation** : un seul installateur `.exe`, sans droits administrateur, désinstallation propre, mise à jour d'une version à l'autre **sans perdre le coffre** | **Fait (CI)** le 9/12, commit 2bac533 : CI Windows verte, étape « Verify Alpha update keeps the private vault and retires the older build » (run 48400984676). L'essai réel sur le PC de Valentin reste à faire (critère 9) |
| 2 | **Premier lancement** : parcours guidé qui crée **mon** Quantic ID (plus « de test »), phrase secrète saisie dans une fenêtre native (jamais dans un terminal) | Partiel : création d'identité de laboratoire, secrets en terminal |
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

