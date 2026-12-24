# easyPFE

Plateforme marocaine d'opportunités et de gestion de **PFE (Projet de Fin d'Études)** conçue selon une approche **PDF-First**, un noyau déterministe Python / PostgreSQL 16 et une isolation de sécurité vérifiable.

- **Opportunités fiables issues des PFE Books** : ingestion de livres PDF officiels et communautaires, extraction structurée avec provenance documentaire et revue humaine obligatoire avant publication.
- **Recherche précise et Fit Score explicable** : filtrage SQL/textuel par ville, saison et compétences (requises, optionnelles, alternatives) avec suivi privé des candidatures.
- **Confidentialité et résilience native** : espace personnel strictement isolé par PostgreSQL RLS, contrôle explicite des sorties externes (`EgressPolicy`) et fonctionnement complet même si l'IA ou les scrapers sont indisponibles.

> **État actuel — Phase `P0` (Fondations techniques)** : le socle PostgreSQL 16 (`P0.1` : schéma, `FORCE RLS`, file durable `SKIP LOCKED`) et les gardes applicatifs (`P0.2` : configuration `app_runtime`, validation PDF, `EgressPolicy`, stockage, publication transactionnelle) sont implémentés et testés. L'API FastAPI, les workers, les sauvegardes/benchmarks et les phases `P1 → P3` sont en attente d'implémentation.

---

## Principes et architecture cible (VPS 8 Go)

- **PDF-First (règle d'or)** : les PFE Books constituent la source de vérité ; sans IA ni scrapers, la plateforme reste pleinement utilisable (recherche, consultation des sources, saisie manuelle, revue et publication).
- **Deterministic Core First** : Python et SQL contrôlent droits, dates, statuts, dédoublonnage, Fit Score, approbations et publications — jamais un LLM.
- **Single Agent First** : aucun multi-agent en `P0`–`P2`, et aucun agent dans le pipeline linéaire d'extraction PDF.
- **Chaîne cible** : `Next.js + TypeScript (P1)` → `FastAPI + SSE` → `PostgreSQL 16 (RLS, recherche, file SKIP LOCKED)` / `Redis` / `R2-S3` → `Worker PyMuPDF isolé (cgroup v2, concurrence PDF = 1)` → `EgressPolicy + passerelle réseau` → `Vision / OCR / LLM autorisés`.
- **Contraintes VPS 8 Go** : réserve de **2 Go** intouchable ; aucun parsing PDF dans FastAPI ; exclus du VPS initial : Docling complet, `bge-reranker-v2-m3` local, Langfuse v3 auto-hébergé, embeddings locaux lourds, navigateurs headless persistants, LangGraph (`P0`/`P1`) et Celery/ARQ. Objectifs de reprise : `RTO ≤ 30 min`, `RPO ≤ 24 h` (Gate #7).

---

## État du dépôt par module

| Module | Chemins principaux | Statut |
| --- | --- | --- |
| **Base de données & RLS (`P0.1`)** | `migrations/001..006_*.sql`, `infrastructure/postgres/` (`migrate.py`, `pool.py`, `session.py`) | Implémenté |
| **Gardes applicatifs (`P0.2`)** | `core/config.py`, `core/documents/`, `core/egress/`, `core/publishing/`, `infrastructure/storage/` | Implémenté *(limites connues ci-dessous)* |
| **Tests isolation & sécurité** | `tests/conftest.py`, `tests/isolation/`, `tests/security/` | Implémenté (PostgreSQL 16 réel) |
| **API FastAPI & SSE** | `apps/api/` (`main.py`, `auth.py`, `routes/`) | Stubs (`P0.3`) |
| **Workers, Backups & Benchmark** | `workers/pdf_worker/`, `workers/reconciler/`, `infrastructure/backups/`, `infrastructure/bench_8gb.sh`, `tests/{reliability,acceptance}/` | Stubs (`P0.3`–`P0.4`) |
| **Produit, IA & Échelle (`P1 → P3`)** | `apps/web/`, `ai/`, `core/{applications,authorization,opportunities,scoring,search}/`, `infrastructure/{network,redis}/`, `evals/` | Placeholders (`.gitkeep`) |

> **Migrations forward-only** : `infrastructure/postgres/migrate.py` applique `001`–`006_*.sql` en vérifiant leur SHA-256 dans `public.schema_migrations`. Ne jamais modifier une migration déjà appliquée ; créer `007_*.sql` pour toute évolution.

---

## Démarrage rapide (Quickstart)

### Prérequis

- **Python** `>= 3.11` (testé en `3.13`)
- **Docker** et **Docker Compose** (`postgres:16-alpine` sur `127.0.0.1:5432`)

### Installation et vérification locale

```bash
# 1. Créer l'environnement virtuel et installer les dépendances
python3 -m venv .venv
.venv/bin/pip install -e ".[dev]"
# Dépendances runtime additionnelles tant qu'elles ne sont pas déclarées dans pyproject.toml :
.venv/bin/pip install psycopg_pool boto3

# 2. Configurer l'environnement local (ne jamais committer .env)
cp .env.example .env

# 3. Valider et démarrer PostgreSQL 16
docker compose config --quiet
docker compose up -d

# 4. Exporter explicitement .env dans le shell courant
set -a && source .env && set +a

# 5. Appliquer et vérifier les migrations SQL
.venv/bin/python infrastructure/postgres/migrate.py

# 6. Lancer les tests (assertions exécutées sous le rôle restreint app_runtime)
.venv/bin/pytest -v
```

> **Note `.env` / DSN** : `migrate.py` et `tests/conftest.py` lisent uniquement les variables d'environnement du processus (sans charger `.env` automatiquement) et basculent sur des DSN `localdev` par défaut si elles sont absentes. Exportez toujours `.env` explicitement avant de les lancer.

### Groupes de variables d'environnement

| Groupe | Variables principales |
| --- | --- |
| **PostgreSQL & rôles** | `POSTGRES_{DB,USER,PORT,PASSWORD}`, `APP_MIGRATOR_PASSWORD`, `APP_RUNTIME_PASSWORD`, `MIGRATOR_DATABASE_URL`, `RUNTIME_DATABASE_URL`, `DB_POOL_{MIN_SIZE,MAX_SIZE,TIMEOUT_SECONDS}` |
| **PDF & `EgressPolicy`** | `MAX_PDF_SIZE_BYTES` (défaut `25 Mio`), `EGRESS_POLICY_VERSION`, `ALLOWED_EGRESS_{PROVIDERS,PURPOSES}`, `COMMUNITY_PENDING_ALLOWED_PAIRS` |
| **Stockage S3 / R2** | `S3_ENDPOINT_URL`, `S3_BUCKET`, `S3_REGION` (`auto`), `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY` (exclus des `repr`) |

---

## Sécurité et invariants non négociables

- **Rôles & `FORCE RLS`** : le runtime utilise exclusivement `app_runtime` (`NOBYPASSRLS`, non-propriétaire) ; `app_migrator` est réservé aux migrations et au nettoyage des fixtures. `app.current_owner_id` est défini uniquement via `SET LOCAL` dans une transaction explicite (`SessionManager`). Unicité toujours scopée par `scope_id` ; `security_audit_log` est strictement *append-only* (métadonnées uniquement).
- **`EgressPolicy` & secrets** : *Default Deny* pour `private` sans consentement explicite, aucun fallback silencieux vers un autre fournisseur, et zéro secret/contenu brut dans les logs, prompts, Redis, `jobs`, `job_events` ou SSE.
- **Immutabilité & publication** : dépôt en quarantaine → validation sur instantané figé (`%PDF-`, taille, SHA-256) → promotion exclusive (`If-None-Match: *`). Toute approbation et publication est liée à `(document_version_id, draft_hash)` ; le retrait (`withdrawn`) masque immédiatement le sujet dans `public_active_sujets`.
- **File durable & SSE** : budget de retry unique dans `jobs`, réservation `FOR UPDATE SKIP LOCKED` avec fencing `lease_token`, `PyMuPDF` borné (`concurrency = 1`), et déconnexion SSE strictement distincte d'une annulation (`POST /api/v1/jobs/{job_id}/cancel`).
- **Limites connues en `P0.2`** : `object_store.py` n'implémente pas encore le préfixe `private/` et utilise temporairement `approved/` ; `core/egress/egress_policy.py` ne lie pas encore `document_version_id` dans `ConsentRecord` (tout correctif devra inclure un test négatif Gate #8 sur PostgreSQL 16 réel).

---

## Qualité, workflow PurpAgent et 8 portes de mise en production

Chaque modification suit le harnais **PurpAgent** en 4 étapes (revue préalable, patch scopé, revue indépendante en lecture seule obligatoire même pour les tâches `benign`, puis clôture). Tout changement touchant `migrations/`, RLS, `EgressPolicy`, jobs/leases, stockage, publication ou BYOK exige un test négatif **Gate #8** exécuté sur une instance PostgreSQL 16 réelle sous `app_runtime`. Les règles complètes et le format des rapports expurgés (`docs/gates/`) sont définis dans [`AGENTS.md`](AGENTS.md) et [`.agents/rules/purpagent-security-harness.md`](.agents/rules/purpagent-security-harness.md).

Aucune mise en production n'est autorisée avant validation documentée des **8 portes** :
1. **Golden Dataset** (≥ 30 sujets, ≥ 20 questions, découpe dev/hidden par livre entier)
2. **PDF-First (« Internet Off »)** (parcours complet sans IA ni scrapers)
3. **Isolation 2 comptes & Egress** (0 fuite entre A et B, même empreinte documentaire incluse)
4. **Immutabilité & Publication** (blocage TOCTOU, double approbation, modification post-approbation, retrait)
5. **Crash & Récupération** (`SIGKILL` worker/enfant, expiration de lease, panne Redis, reprise SSE)
6. **Benchmark VPS 8 Go** (0 OOM, worker borné, `p95` recherche ≤ 2× baseline, drainage de file)
7. **Restauration à froid** (secrets, intégrité R2/S3, suppressions réappliquées, `RTO ≤ 30 min`, `RPO ≤ 24 h`)
8. **Régression de sécurité CI/CD** (test négatif PostgreSQL 16 `app_runtime` + revue indépendante)

---

## Feuille de route (`P0 → P3`)

| Phase | Périmètre |
| --- | --- |
| **P0 — Verified Foundation** | Schéma, rôles, RLS, upload immuable, worker `PyMuPDF`, `JobRepository`/leases/`Reconciler`, `job_events`, `EgressPolicy`, publication transactionnelle, backup & benchmark 8 Go |
| **P1 — Core Product** | Next.js, uploads public/community/private, Opportunity Radar (`tsvector`), Fit Score explicable, candidatures, revue côte à côte, SSE reprenable, Golden Dataset + benchmark A/B/C/D avant IA, Pydantic AI + OCR/Vision sélectif |
| **P1.5 — BYOK & Routing** | Cycle de vie `user_api_keys` (AES-256-GCM, rotation, révocation, restauration), routage dynamique, suivi des coûts |
| **P2 — Playbook & Hybrid RAG** | Playbook mono-agent Pydantic AI, citations vérifiées/abstention, évaluation `pgvector` + RRF, mémoire explicite, anti-livelock |
| **P3 — Measured Scale** | Reranker benchmarké, scrapers isolés, extension navigateur, observabilité hors VPS, multi-agent uniquement si gain ≥ +5 pts sur jeu caché |

---

## Documentation de référence

- [`docs/gates/ARCHITECTURE_v2.1.1.md`](docs/gates/ARCHITECTURE_v2.1.1.md) — spécification d'architecture faisant autorité
- [`AGENTS.md`](AGENTS.md) — guide d'ingénierie, invariants de sécurité et règles PurpAgent
- [`docs/gates/`](docs/gates/) — rapports de portes et sorties `pytest` expurgées