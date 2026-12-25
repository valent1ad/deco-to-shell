# deco-to-shell

Reprendre la main en **root**, avec un vrai shell SSH, sur un routeur
**TP-Link Deco X3000-5G** — seul, avec le compte TP-Link auquel le Deco est rattaché,
sans l'application Deco, sans le cloud TP-Link et sans accès à Internet.

Testé sur un **Deco X3000-5G** (matériel 2.0, firmware 1.1.3, architecture ARM 64 bits,
noyau 4.19). D'autres Deco peuvent fonctionner s'ils exposent le même serveur SSH d'origine
et la même commande de diagnostic, mais cela n'a pas été vérifié.

## Pourquoi

Le Deco n'offre aucun accès shell : pas de SSH utilisable, pas de telnet, rien dans
l'interface. Son serveur SSH d'origine (port 20001) accepte bien le compte TP-Link, mais
refuse tout shell : il ne sert qu'à ouvrir un tunnel vers deux ports internes du routeur.

`deco-acces.sh` se sert de ce tunnel et d'une commande de diagnostic cachée pour exécuter
des commandes en root, puis — avec `--shell` — installe un **vrai serveur SSH** sur le Deco
et ouvre une session root ordinaire (shell interactif, `scp`, le tout).

## Prérequis

- être sur le réseau du Deco (son Wi-Fi ou un de ses ports Ethernet) ;
- connaître le **compte TP-Link** (courriel + mot de passe) auquel le Deco est rattaché ;
- `ssh` et `python3` (bibliothèque standard seulement). Présents d'origine sur macOS et Linux.

Rien d'autre : pas d'application Deco, pas de cloud, pas d'Internet, pas de dépendance à
installer. Un seul fichier, `deco-acces.sh`.

> ⚠️ Le Deco **verrouille l'entrée pendant 120 minutes après 10 mots de passe erronés.**
> Vérifiez le mot de passe avant d'insister.

## Utilisation

```sh
# Vérifier que l'accès fonctionne (ne lance aucune commande root)
./deco-acces.sh --etat

# Une commande root ponctuelle
./deco-acces.sh 'id; uname -a'

# Un script entier
./deco-acces.sh -f mon-script.sh

# Invite interactive : une commande root par ligne
./deco-acces.sh

# VRAI SHELL root : installe un serveur SSH complet sur le Deco et s'y connecte
./deco-acces.sh --shell

# Retirer ce serveur SSH et tout ce qui a été posé
./deco-acces.sh --shell-arret
```

Le script demande le **courriel** du compte TP-Link, puis son **mot de passe** (jamais
affiché). Pour `--shell`, il demande en plus la **clé publique SSH à autoriser pour root** :

- collez la ligne de la clé (`ssh-ed25519 AAAA…`, `ecdsa-…` ou `ssh-rsa …`) ;
- ou donnez le chemin d'un fichier `.pub` ;
- ou appuyez sur Entrée pour prendre la clé de ce poste (`~/.ssh/id_ed25519`, sinon une
  clé est créée dans `~/.config/deco-acces/`).

Si la clé est celle de ce poste, la session root s'ouvre aussitôt. Si c'est la clé d'un
autre poste, le script autorise la clé et affiche la commande à lancer depuis cet autre
poste. Une clé **privée** collée par erreur est refusée.

Une fois `--shell` lancé, on revient quand on veut, sans ce script :

```sh
ssh -p 2022 root@192.168.68.1
```

## Comment ça marche

1. **Entrée par le compte TP-Link.** Le serveur SSH d'origine du Deco (port 20001) accepte
   un identifiant égal au **SHA-1 du courriel** du compte, avec le **mot de passe TP-Link
   tel quel**. Il n'accorde pas de shell, seulement un tunnel (`direct-tcpip`) vers deux
   ports de la boucle locale du Deco :
   - `127.0.0.1:20002` — le serveur de commandes interne (`tmpsvr`) ;
   - `127.0.0.1:20003` — un petit serveur web (racine `/var/firmwares`).

2. **Exécution root.** Le serveur de commandes interne expose une commande de diagnostic
   qui exécute, **en root**, le texte qu'on lui passe. Le script l'emploie pour lancer ses
   commandes ; la sortie est déposée dans `/var/firmwares` le temps d'être relue par le
   tunnel, puis effacée.

3. **Vrai shell (`--shell`).** Le serveur SSH de TP-Link ayant le canal « session » retiré
   de son binaire, le script embarque **son propre serveur SSH** : un
   [dropbear](https://github.com/mkj/dropbear) complet, compilé en statique pour l'ARM
   64 bits du Deco, **sans authentification par mot de passe** (clé seule). Il l'envoie sur
   le Deco par un tunnel inverse, l'installe et le lance en root sur l'adresse LAN du Deco,
   **port 2022**.

### Survie au redémarrage

La racine du Deco est en lecture seule et `/etc` vit en mémoire vive : rien n'y survit à un
redémarrage. `--shell` contourne cela en deux points :

- le binaire, les clés autorisées et un lanceur sont rangés dans **`/data/vs_ssh`**, une
  partition persistante que le firmware n'utilise presque pas ;
- un script d'origine du Deco, appelé à chaque démarrage, compose une commande à partir d'un
  **réglage sauvegardé** et la passe à `eval`. Le script y accroche l'appel du lanceur de
  telle façon que la commande d'origine reste **identique** ; le lanceur est simplement
  appelé au passage. Une garde en arrière-plan relance le serveur et remet la règle de
  pare-feu toutes les 30 secondes.

Résultat : après un redémarrage, le serveur SSH revient tout seul en moins d'une minute.
`--shell-arret` retire le réglage, la garde, le serveur et le dossier `/data/vs_ssh`, et
remet la configuration dans son état d'origine (relue et vérifiée en flash).

## Port 2022 plutôt que 22

À travers certains routeurs intermédiaires, les connexions répétées vers le port 22 du Deco
se perdaient lors des essais, alors qu'un port banal passe sans problème. Le serveur écoute
donc par défaut sur **2022**. Pour imposer le port 22 :

```sh
DECO_PORT_SHELL=22 ./deco-acces.sh --shell
```

## Variables d'environnement

| Variable | Rôle |
|---|---|
| `DECO_HOTE` | adresse du Deco (défaut `192.168.68.1`) |
| `DECO_PORT_SHELL` | port d'écoute du vrai shell (défaut `2022`) |
| `DECO_COURRIEL` | courriel TP-Link, pour éviter la question |
| `DECO_MOT_DE_PASSE` | mot de passe TP-Link (à éviter : préférez la saisie) |
| `DECO_CLE_PUBLIQUE` | clé publique à autoriser (ligne ou chemin de fichier) |
| `DECO_CLE` | clé privée de ce poste à employer pour la session |
| `DELAI` | délai par commande, en secondes (défaut 60) |

## Recompiler le serveur SSH embarqué

Le dropbear embarqué dans `deco-acces.sh` peut être recompilé depuis les sources officielles
(nécessite Docker) :

```sh
./construire-dropbear.sh            # version par défaut
./construire-dropbear.sh DROPBEAR_2025.88
```

Le script compile dropbear en statique (musl) pour l'ARM 64 bits, clé seule, puis remplace
la charge à la fin de `deco-acces.sh`. L'empreinte SHA-256 du binaire est inscrite dans la
charge et revérifiée sur le Deco à l'installation.

Licence du serveur SSH embarqué : voir [`LICENCE-dropbear`](LICENCE-dropbear).

## Limites

- Une **mise à jour du firmware** peut retirer la commande de diagnostic : l'entrée root par
  le compte TP-Link cesserait alors (le script le dit). Le vrai shell déjà installé, lui,
  continue tant que le script de démarrage du Deco n'est pas réécrit.
- Un **retour d'usine** efface le réglage d'accroche (il faut relancer `--shell`) et peut
  effacer `/data`. Ce cas n'a pas été testé.
- Tout a été vérifié depuis un poste **distant du réseau du Deco** (via un rebond SSH) ;
  l'usage depuis un poste branché directement sur le réseau du Deco n'a pas été testé
  séparément mais devrait être identique, en plus simple (pas de rebond).

## Avertissement

Pour votre propre matériel. Reprendre la main en root sur un routeur peut annuler sa
garantie et, mal employé, le rendre inutilisable. Vous êtes seul responsable de ce que vous
en faites.
