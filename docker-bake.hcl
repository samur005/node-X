variable "TAG" {
    default = "dev"
}

variable "REGISTRIES" {
    default = ["ghcr.io/samur005/node-x"]
}

variable "VARIANTS" {
    default = {
        plain = {
            integrations = "qwdtt,awg,olcrtc,singbox,mieru"
            suffix       = ""
        }
    }
}

target "node" {
    name = variant

    matrix = {
        variant = ["plain"]
    }

    context    = "."
    dockerfile = "docker/Dockerfile"
    platforms  = ["linux/amd64", "linux/arm64"]

    args = {
        INTEGRATIONS = VARIANTS[variant].integrations
    }

    tags = [
        for registry in REGISTRIES : "${registry}:${TAG}${VARIANTS[variant].suffix}"
    ]
}

group "default" {
    targets = ["plain"]
}
