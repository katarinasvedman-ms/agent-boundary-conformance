import os

import pytest

from conformance.cases import fixture_for, run_case
from conformance.client import Client
from conformance.runner import integration_config, load_spec


pytestmark = pytest.mark.integration
CASES = [(item["id"], case) for item in load_spec() for case in item["cases"]]


@pytest.mark.parametrize("invariant,case", CASES, ids=[case for _, case in CASES])
def test_deployed_contract(invariant, case):
    observer = integration_config()
    client = Client(
        os.environ["AB_ENDPOINT"], os.environ["AB_CONTROL_TOKEN"], observer=observer,
        deployed_endpoint=os.environ["AB_DEPLOYED_ENDPOINT"], deployed_token=os.environ["AB_DEPLOYED_TOKEN"],
    )
    client.start(fixture_for(case))
    try:
        run_case(client, case)
    finally:
        client.close()
