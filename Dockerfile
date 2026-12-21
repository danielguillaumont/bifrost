# Bifröst in a container: Python + Terraform + the AWS emulator, no AWS account needed.
#   docker build -t bifrost .
#   docker run --rm -v "$PWD/runtime:/bifrost/runtime" bifrost saga
FROM python:3.13-slim

ARG TERRAFORM_VERSION=1.17.3

# Debian's security updates first (the base image lags behind them), then Terraform from HashiCorp,
# verified against the published SHA-256 checksum.
RUN apt-get update \
 && apt-get upgrade -y \
 && apt-get install -y --no-install-recommends curl unzip ca-certificates \
 && cd /tmp \
 && curl -fsSLO "https://releases.hashicorp.com/terraform/${TERRAFORM_VERSION}/terraform_${TERRAFORM_VERSION}_linux_amd64.zip" \
 && curl -fsSLO "https://releases.hashicorp.com/terraform/${TERRAFORM_VERSION}/terraform_${TERRAFORM_VERSION}_SHA256SUMS" \
 && grep "linux_amd64.zip" "terraform_${TERRAFORM_VERSION}_SHA256SUMS" | sha256sum -c - \
 && unzip -q "terraform_${TERRAFORM_VERSION}_linux_amd64.zip" -d /usr/local/bin \
 && rm -f /tmp/terraform_* \
 && apt-get purge -y curl unzip && apt-get autoremove -y && rm -rf /var/lib/apt/lists/*

WORKDIR /bifrost
COPY pyproject.toml README.md ./
COPY src ./src
COPY terraform ./terraform
RUN pip install --no-cache-dir .

# Bake the AWS provider into the image so a run needs no registry download.
ENV TF_PLUGIN_CACHE_DIR=/opt/terraform-plugins
RUN mkdir -p "$TF_PLUGIN_CACHE_DIR" \
 && terraform -chdir=terraform/asgard init -backend=false -input=false \
 && rm -rf terraform/asgard/.terraform

# Never run as root.
RUN useradd --create-home --uid 10001 bifrost && mkdir -p runtime && chown -R bifrost /bifrost
USER bifrost

ENTRYPOINT ["bifrost"]
CMD ["saga"]
