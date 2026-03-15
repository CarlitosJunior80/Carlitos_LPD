

"""
Autor: Carlitos Gomes Júnior
Número: 26322
Curso: Mestrado em Engenharia de Segurança Informática (MESI)
Unidade Curricular: Linguagens de Programação Dinâmicas
Instituição: Instituto Politécnico de Beja
Ano Letivo: 2025/2026
"""

"""
Aplicação de Segurança Informática

Descrição:
Este ficheiro funciona como ponto de entrada da aplicação.
Através de um menu interativo no terminal, o utilizador pode
executar diferentes módulos de segurança informática.

Funcionalidades disponíveis:
- Scanner de Portas
- Analisador de Logs
- Password Manager
- Verificação de Segurança Web
- Chat Seguro
- Geração de Relatório PDF
- Port Knocking
- Simulação Académica de Flood

Cada funcionalidade é implementada em módulos independentes
localizados na pasta modules.
"""

# Importação das funções principais de cada módulo da aplicação
from modules.port_scanner import run_port_scanner
from modules.log_analyzer import run_log_analyzer
from modules.password_manager import run_password_manager
from modules.web_checker import run_web_checker
from modules.secure_chat_server import run_secure_chat_server
from modules.secure_chat_client import run_secure_chat_client
from modules.report_pdf import run_report_pdf
from modules.port_knocking import run_port_knocking
from modules.flood_simulator import run_flood_simulator


def menu():
    """
    Apresenta o menu principal da aplicação.

    Esta função mostra ao utilizador as opções disponíveis
    e encaminha a execução para o módulo correspondente,
    de acordo com a opção escolhida.

    O menu mantém-se em execução até que o utilizador
    selecione a opção de saída.
    """
    while True:
        # Apresentação do menu principal
        print("\n==============================")
        print("   APLICAÇÃO DE SEGURANÇA")
        print("==============================")
        print("1 - Scanner de Portas")
        print("2 - Analisador de Logs")
        print("3 - Password Manager")
        print("4 - Verificação Segurança Web")
        print("5 - Chat Seguro")
        print("6 - Gerar Relatório PDF")
        print("7 - Port Knocking")
        print("8 - Simulação Académica de Flood")
        print("0 - Sair")

        # Leitura da opção escolhida pelo utilizador
        opcao = input("\nEscolha uma opção: ")

        # Executar o módulo de scanner de portas
        if opcao == "1":
            run_port_scanner()

        # Executar o módulo de análise de logs
        elif opcao == "2":
            run_log_analyzer()

        # Executar o módulo de gestão segura de passwords
        elif opcao == "3":
            run_password_manager()

        # Executar o módulo de verificação de segurança web
        elif opcao == "4":
            run_web_checker()

        # Executar o submenu do chat seguro
        elif opcao == "5":
            print("\n=== CHAT SEGURO ===")
            print("1 - Iniciar servidor")
            print("2 - Iniciar cliente")

            # Leitura da opção do submenu
            sub = input("Escolha uma opção: ").strip()

            # Iniciar servidor de chat
            if sub == "1":
                run_secure_chat_server()

            # Iniciar cliente de chat
            elif sub == "2":
                run_secure_chat_client()

            # Opção inválida no submenu
            else:
                print("Opção inválida.")

        # Executar o módulo de geração de relatório PDF
        elif opcao == "6":
            run_report_pdf()

        # Executar a técnica de port knocking
        elif opcao == "7":
            run_port_knocking()

        # Executar o simulador académico de flood
        elif opcao == "8":
            run_flood_simulator()

        # Terminar a aplicação
        elif opcao == "0":
            print("A sair da aplicação...")
            break

        # Tratar opções inválidas
        else:
            print("Opção inválida.")


# Executa a aplicação apenas quando este ficheiro é corrido diretamente
if __name__ == "__main__":
    menu()
