# otterwiki (chart Helm de la coopérative)

Ce dépôt ne contient plus que le chart Helm (`helm/`) qui déploie
[An Otter Wiki](https://github.com/redimp/otterwiki) avec l'**image officielle**
[`redimp/otterwiki`](https://hub.docker.com/r/redimp/otterwiki), derrière un
sidecar oauth2-proxy (Google SSO, `AUTH_METHOD=PROXY_HEADER`).

- `helm/values.yaml` : valeurs communes ;
- `helm/values-nonprod.yaml` / `helm/values-prod.yaml` : surcharges par environnement.

Déploiement : Applications ArgoCD `wiki` déclarées dans
`coopTilleuls/opentofu-scaleway-infra-mut` (`2_environments/3_k8s_objects`,
`var.namespaces.wiki.argocd`). Nonprod suit la branche `nonprod`, prod la branche `main`.

Mises à jour des images (otterwiki, oauth2-proxy) : Dependabot (`.github/dependabot.yml`,
écosystème `docker` sur `helm/`), qui ouvre des PR vers la branche `nonprod`.
