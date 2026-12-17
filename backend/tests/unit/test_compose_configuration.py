import re
from pathlib import Path


def test_nginx_published_port_is_bound_to_loopback() -> None:
    compose_path = Path(__file__).parents[3] / "docker-compose.yml"
    compose_text = compose_path.read_text(encoding="utf-8")

    nginx_service = re.search(
        r"(?ms)^  nginx:\s*\n(?P<body>.*?)(?=^  [\w-]+:\s*$|\Z)",
        compose_text,
    )
    assert nginx_service is not None

    ports = re.search(
        r"(?ms)^    ports:\s*\n(?P<body>.*?)(?=^    [\w-]+:\s*$|\Z)",
        nginx_service.group("body"),
    )
    assert ports is not None
    assert re.search(r"(?m)^        host_ip:\s*127\.0\.0\.1\s*$", ports.group("body"))
    assert re.search(
        r'(?m)^        published:\s*"\$\{NGINX_PORT:-8080\}"\s*$',
        ports.group("body"),
    )


def test_postgres_and_redis_are_private_to_the_project_app_network() -> None:
    compose_path = Path(__file__).parents[3] / "docker-compose.yml"
    compose_text = compose_path.read_text(encoding="utf-8")

    for service_name in ("postgres", "redis"):
        service = re.search(
            rf"(?ms)^  {service_name}:\s*\n(?P<body>.*?)(?=^  [\w-]+:\s*$|\Z)",
            compose_text,
        )
        assert service is not None
        assert not re.search(r"(?m)^    ports:\s*$", service.group("body"))

        networks = re.search(
            r"(?ms)^    networks:\s*\n(?P<body>.*?)(?=^    [\w-]+:\s*$|\Z)",
            service.group("body"),
        )
        assert networks is not None
        assert re.search(r"(?m)^      - app-network\s*$", networks.group("body"))
        assert not re.search(r"(?m)^\s+- proxy-network\s*$", networks.group("body"))


def test_postgres_volume_and_networks_use_compose_project_scoping() -> None:
    compose_path = Path(__file__).parents[3] / "docker-compose.yml"
    compose_text = compose_path.read_text(encoding="utf-8")

    assert "container_name:" not in compose_text
    assert re.search(
        r"(?m)^\s+- postgres-data:/var/lib/postgresql/data\s*$", compose_text
    )

    volumes = re.search(
        r"(?ms)^volumes:\s*\n(?P<body>.*?)(?=^networks:\s*$|\Z)",
        compose_text,
    )
    assert volumes is not None
    assert re.search(r"(?m)^  postgres-data:\s*$", volumes.group("body"))
    assert not re.search(r"(?m)^\s+name:", volumes.group("body"))

    networks = re.search(
        r"(?ms)^networks:\s*\n(?P<body>.*)\Z",
        compose_text,
    )
    assert networks is not None
    assert not re.search(r"(?m)^\s+name:", networks.group("body"))


def test_local_lab_network_is_internal_and_excludes_data_services() -> None:
    compose_path = Path(__file__).parents[3] / "docker-compose.yml"
    compose_text = compose_path.read_text(encoding="utf-8")

    backend = re.search(
        r"(?ms)^  backend:\s*\n(?P<body>.*?)(?=^  [\w-]+:\s*$|\Z)",
        compose_text,
    )
    assert backend is not None
    backend_networks = re.search(
        r"(?ms)^    networks:\s*\n(?P<body>.*?)(?=^    [\w-]+:\s*$|\Z)",
        backend.group("body"),
    )
    assert backend_networks is not None
    assert re.search(
        r"(?m)^      - local-lab-network\s*$",
        backend_networks.group("body"),
    )

    lab_network = re.search(
        r"(?ms)^  local-lab-network:\s*\n(?P<body>.*?)(?=^  [\w-]+:\s*$|\Z)",
        compose_text,
    )
    assert lab_network is not None
    assert re.search(r"(?m)^    internal:\s*true\s*$", lab_network.group("body"))
    assert re.search(
        r"(?m)^\s+- subnet: \$\{LOCAL_LAB_NETWORK_SUBNET:-172\.29\.0\.0/24\}\s*$",
        lab_network.group("body"),
    )

    for service_name in ("postgres", "redis", "assessment-worker", "nginx"):
        service = re.search(
            rf"(?ms)^  {service_name}:\s*\n(?P<body>.*?)(?=^  [\w-]+:\s*$|\Z)",
            compose_text,
        )
        assert service is not None
        assert "local-lab-network" not in service.group("body")
    assert re.search(r"(?m)^  juice-shop:\s*$", compose_text) is None
