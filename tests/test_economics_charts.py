"""Chart rendering is an optional consumer feature, separate from running simulations."""

from __future__ import annotations

import importlib.util
import struct
import subprocess
import sys
from pathlib import Path

import numpy as np
import pytest

from citrate_sdk.economics import (
    EPOCHS_PER_YEAR,
    EpochSnapshot,
    SimulationResult,
    charts,
)


def _history() -> SimulationResult:
    return SimulationResult(
        scenario="medium",
        total_years=5,
        epochs=[
            EpochSnapshot(
                epoch=i * EPOCHS_PER_YEAR // 2,
                circulating_supply=1100 + 100 * i,
                total_minted=1500 + 200 * i,
                total_burned=7 * i,
                total_staked=400 + 93 * i,
                staking_ratio=0.2 + i / 50,
                apy=8.0 - i / 2,
                fee_revenue=100 * i,
                validator_revenue=23 * i,
                creator_revenue=30 * i,
                treasury_revenue=12 * i,
                infra_revenue=15 * i,
                staker_revenue=15 * i,
                facilitator_revenue=5 * i,
                salt_price_usd=0.25 + i / 10,
                floor_price_usd=0.4 + i / 20,
            )
            for i in range(11)
        ],
    )


def test_simulation_import_does_not_load_a_renderer() -> None:
    subprocess.run(
        [
            sys.executable,
            "-c",
            "import sys, citrate_sdk.economics; "
            "assert 'matplotlib' not in sys.modules and 'PIL' not in sys.modules",
        ],
        check=True,
    )
    years = charts._epochs_to_years(_history().to_arrays()["epoch"])
    assert isinstance(years, np.ndarray)
    np.testing.assert_allclose(years, np.arange(11) / 2, atol=1 / EPOCHS_PER_YEAR)


def test_missing_chart_renderer_has_actionable_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setitem(sys.modules, "matplotlib.figure", None)
    target = tmp_path / "result.png"
    with pytest.raises(ImportError, match="matplotlib"):
        charts.plot_supply_curve(_history(), str(target))
    assert not target.exists()


def test_all_public_charts_have_an_explicit_renderer_boundary(tmp_path: Path) -> None:
    """Exercise all eight exports both in the base SDK and a consumer with Matplotlib."""
    result = _history()
    renderers = [
        lambda path: charts.plot_supply_curve(result, path),
        lambda path: charts.plot_staking_apy(result, path),
        lambda path: charts.plot_fee_revenue(result, path),
        lambda path: charts.plot_burn_analysis(result, path),
        lambda path: charts.plot_floor_price(result, path),
        lambda path: charts.plot_death_spiral({"medium": result}, path),
        lambda path: charts.plot_sensitivity_heatmap({(1.0, 1.0): result}, path),
        lambda path: charts.plot_revenue_breakdown(result, path),
    ]
    installed = importlib.util.find_spec("matplotlib") is not None
    rendered: set[bytes] = set()
    for index, render in enumerate(renderers):
        path = tmp_path / f"chart-{index}.png"
        if not installed:
            with pytest.raises(ImportError, match="matplotlib"):
                render(str(path))
            assert not path.exists()
            continue
        render(str(path))
        png = path.read_bytes()
        assert png.startswith(b"\x89PNG\r\n\x1a\n")
        width, height = struct.unpack(">II", png[16:24])
        assert width > 1000 and height > 500
        assert b"IDAT" in png and png[-8:-4] == b"IEND"
        rendered.add(png)
    if installed:
        assert len(rendered) == len(renderers)
