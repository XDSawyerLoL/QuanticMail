# Quantic Sillage Hub — v1 « produit fini » (Windows)

Décision de Valentin, 9 décembre 2026 : le Hub à finir est **l'application Windows** qui réunit les produits Quantic dans une seule fenêtre, Quantic ID en premier.
Point de départ : branche `integration/quantic-sillage-native-20261126` (PR #120) — interface Windows Forms à 7 pages (`scripts/Quantic-Sillage-Alpha.ps1`), coffre Go/OpenSSL, installateur NSIS par utilisateur. Aujourd'hui tout y est en **mode laboratoire** (« identité de test », « documents de test », secrets saisis en terminal).

Branche de travail : `hub/v1-fini-20261209`. Jamais de fusion vers `main`, jamais de release publique sans accord explicite de Valentin.

## Ce que veut dire « fini » pour la v1

La v1 couvre ce qui peut fonctionner **en local, sans serveur**. Messagerie et Paiements dépendent de relais et de témoins réseau non audités : ils restent visibles mais marqués « Bientôt » en v1, sans faux contenu.

| # | Critère | État au 9/12 |
|---|---------|--------------|
| 1 | **Installation** : un seul installateur `.exe`, sans droits administrateur, désinstallation propre, mise à jour d'une version à l'autre **sans perdre le coffre** | Partiel : NSIS par utilisateur OK, mais une nouvelle version refuse d'écraser l'ancienne (pas de mise à jour) |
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
