# InfraFence 1-Click Droplet for the DigitalOcean Marketplace.
# Build: packer init config.pkr.hcl && packer build marketplace-image.pkr.hcl
# Needs DIGITALOCEAN_TOKEN (a personal access token of the vendor team) in the environment.

variable "do_token" {
  type      = string
  default   = env("DIGITALOCEAN_TOKEN")
  sensitive = true
}

variable "region" {
  type    = string
  default = "fra1"
}

locals {
  apt_packages = "curl ca-certificates openssl ipset ufw"
  image_name   = "infrafence-24-04-snapshot-${formatdate("YYYYMMDDhhmm", timestamp())}"
}

source "digitalocean" "infrafence" {
  # The smallest plan, so the image fits every Droplet size (disks cannot shrink).
  api_token     = var.do_token
  image         = "ubuntu-24-04-x64"
  region        = var.region
  size          = "s-1vcpu-1gb"
  ssh_username  = "root"
  snapshot_name = local.image_name
  monitoring    = false
  ipv6          = false
}

build {
  sources = ["source.digitalocean.infrafence"]

  provisioner "shell" {
    inline = ["cloud-init status --wait"]
  }

  provisioner "file" {
    source      = "files/etc/"
    destination = "/etc/"
  }

  provisioner "file" {
    source      = "files/opt/"
    destination = "/opt/"
  }

  provisioner "file" {
    source      = "files/usr/"
    destination = "/usr/"
  }

  provisioner "shell" {
    inline = ["mkdir -p /var/lib/cloud/scripts/per-instance"]
  }

  provisioner "file" {
    source      = "files/var/"
    destination = "/var/"
  }

  provisioner "shell" {
    environment_vars = [
      "DEBIAN_FRONTEND=noninteractive",
      "LC_ALL=C",
      "LANG=en_US.UTF-8",
      "LC_CTYPE=en_US.UTF-8",
      "APT_PACKAGES=${local.apt_packages}",
    ]
    scripts = [
      "scripts/01-setup.sh",
      "scripts/90-cleanup.sh",
      "scripts/99-img-check.sh",
    ]
  }
}
