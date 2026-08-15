"""Deteccao de ambiente de execucao.

Modulo deliberadamente minusculo e sem importacoes pesadas no topo: ele e
carregado pelos scripts de terminal (``main.py``, ``demo_recording.py``) so
para descobrir como foram iniciados. Importar o ``app`` inteiro para isso
carregaria o Streamlit e faria a CLI cuspir avisos de contexto ausente.
"""

from __future__ import annotations


def rodando_no_streamlit() -> bool:
    """True quando este processo foi iniciado por ``streamlit run``.

    Serve para os scripts de terminal perceberem que foram apontados por
    engano como arquivo principal de um deploy e delegarem para o painel. Sem
    isso, rodariam como script comum, sem criar nenhum elemento Streamlit — e
    o resultado na tela seria uma pagina em branco.
    """
    try:
        from streamlit.runtime.scriptrunner import get_script_run_ctx
    except Exception:
        return False

    try:
        # suppress_warning evita o aviso "missing ScriptRunContext!" sujar a
        # saida da CLI: aqui a ausencia de contexto e justamente a resposta
        # que queremos, nao um problema.
        return get_script_run_ctx(suppress_warning=True) is not None
    except TypeError:
        # Versoes antigas nao aceitam o parametro.
        return get_script_run_ctx() is not None
    except Exception:
        return False
