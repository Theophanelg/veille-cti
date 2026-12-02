# Branche `donnees` — données non fiables

Cette branche reçoit tout ce que produisent la tâche du matin et les robots :
`data/` (bulletins au format JSON), `raw/` (collectes), `critique/` (alertes CVE critiques, état, archive).

Rien ici n'est publié tel quel : le robot de publication (code sur `main`) valide ces données,
régénère toutes les pages et les déploie. Une page HTML déposée ici n'est jamais servie.
