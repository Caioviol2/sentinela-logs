from pathlib import Path

from streamlit.testing.v1 import AppTest

APP = str(Path(__file__).resolve().parent.parent / "app.py")


def test_painel_abre_com_o_exemplo():
    app = AppTest.from_file(APP, default_timeout=60).run()
    assert not app.exception
    assert app.title[0].value == "Sentinela"
    metricas = {m.label: m.value for m in app.metric}
    assert metricas["Alertas de severidade alta"] == "4"
