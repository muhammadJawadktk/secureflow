#!/usr/bin/env bash
# Deploy SecureFlow (pipeline API + dashboard + MCP lab) to Google Cloud Run, using
# Gemini on Vertex AI (billed to the project; no API key) and Google DLP.
#
# Run on a laptop logged in with:  gcloud auth login
# Usage:  PROJECT_ID=my-project bash scripts/deploy_cloud_run.sh
# Optional: REGION (default us-central1), SECUREFLOW_MODEL, SECUREFLOW_VICTIM_MODEL,
#           GITHUB_TOKEN + GITHUB_REPO for real draft PRs.
set -euo pipefail

: "${PROJECT_ID:?set PROJECT_ID}"
REGION="${REGION:-us-central1}"
SERVICE="${SERVICE:-secureflow}"
MODEL="${SECUREFLOW_MODEL:-gemini-3-flash-preview}"
VICTIM="${SECUREFLOW_VICTIM_MODEL:-gemini-3.7-flash}"

gcloud config set project "$PROJECT_ID" >/dev/null

echo "1/5 Enabling APIs (Vertex AI, Cloud Run, Cloud Build, Artifact Registry, DLP, Firestore)"
gcloud services enable aiplatform.googleapis.com run.googleapis.com cloudbuild.googleapis.com \
  artifactregistry.googleapis.com dlp.googleapis.com firestore.googleapis.com secretmanager.googleapis.com

echo "2/5 Firestore database (skipped if it already exists)"
gcloud firestore databases create --location="$REGION" >/dev/null 2>&1 || true

echo "3/5 Permissions for the Cloud Run service account (Gemini, DLP, Firestore, building)"
SA="$(gcloud projects describe "$PROJECT_ID" --format='value(projectNumber)')-compute@developer.gserviceaccount.com"
for role in roles/aiplatform.user roles/dlp.user roles/datastore.user roles/run.builder \
            roles/logging.logWriter roles/storage.objectViewer roles/artifactregistry.writer \
            roles/run.admin roles/iam.serviceAccountUser roles/cloudbuild.builds.builder; do
  gcloud projects add-iam-policy-binding "$PROJECT_ID" --member="serviceAccount:$SA" \
    --role="$role" --condition=None >/dev/null
done

echo "4/5 Shipping tonight's real runs so the cloud dashboard starts with them"
if [[ -f out/runs.json ]]; then
  cp out/runs.json data/demo_runs.json
  echo "    copied out/runs.json -> data/demo_runs.json"
fi

SECRETS=""
if [[ -n "${GITHUB_TOKEN:-}" ]]; then
  if gcloud secrets describe secureflow-github-token >/dev/null 2>&1; then
    printf '%s' "$GITHUB_TOKEN" | gcloud secrets versions add secureflow-github-token --data-file=- >/dev/null
  else
    printf '%s' "$GITHUB_TOKEN" | gcloud secrets create secureflow-github-token --data-file=- >/dev/null
  fi
  gcloud projects add-iam-policy-binding "$PROJECT_ID" --member="serviceAccount:$SA" \
    --role=roles/secretmanager.secretAccessor --condition=None >/dev/null
  SECRETS="GITHUB_TOKEN=secureflow-github-token:latest"
fi

echo "5/5 Building and deploying (takes 5 to 10 minutes)"
ENV="GOOGLE_GENAI_USE_VERTEXAI=True,GOOGLE_CLOUD_PROJECT=$PROJECT_ID,GOOGLE_CLOUD_LOCATION=global"
ENV="$ENV,SECUREFLOW_MODEL=$MODEL,SECUREFLOW_VICTIM_MODEL=$VICTIM,SECUREFLOW_MIN_INTERVAL=5"
ENV="$ENV,SECUREFLOW_DLP=1,SECUREFLOW_FIRESTORE=1,SECUREFLOW_DEMO_SEED=1"
[[ -n "${GITHUB_REPO:-}" ]] && ENV="$ENV,GITHUB_REPO=$GITHUB_REPO"
ARGS=(--source . --region "$REGION" --memory 2Gi --cpu 2 --timeout 900 --concurrency 10
      --max-instances 2 --no-cpu-throttling --allow-unauthenticated --set-env-vars "$ENV" --quiet)
[[ -n "$SECRETS" ]] && ARGS+=(--set-secrets "$SECRETS")
gcloud run deploy "$SERVICE" "${ARGS[@]}"

URL="$(gcloud run services describe "$SERVICE" --region "$REGION" --format='value(status.url)')"
echo
echo "Deployed. Dashboard: $URL/dashboard"
echo "Note: --allow-unauthenticated makes the dashboard public for the demo. Delete the service after the event."
