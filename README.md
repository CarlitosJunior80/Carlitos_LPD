
import os
import sys
import re
import shutil
import stat
import socket
import time
import random
import sqlite3
import hashlib  # (mantido do teu código)
from datetime import datetime
from os import system, name
from time import sleep
import csv
import getpass
import json
import base64

# ReportLab / PDF
from reportlab.pdfgen import canvas
from reportlab.lib.pagesizes import letter, landscape

# Matplotlib (mantido)
import matplotlib.pyplot as plt  # noqa: F401

# PyCryptodomeX (backup)
from Cryptodome.Cipher import AES
from Cryptodome.Random import get_random_bytes
from Cryptodome.Protocol.KDF import PBKDF2

# GeoIP2
import geoip2.database

# Password Manager (RSA + AESGCM + 2FA)
import pyotp
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.fernet import Fernet, InvalidToken


# ========================= VARIÁVEIS GLOBAIS =========================
mensagens = []
ARQ_MENSAGENS = "mensagens.txt"
DB_NAME = "seguranca.db"

# ========================= GEOIP2 =========================
GEOIP_DB = "GeoLite2-Country.mmdb"
try:
    geoip_reader = geoip2.database.Reader(GEOIP_DB)
except Exception as e:
    print("Erro ao abrir banco de dados GeoIP2:", e)
    geoip_reader = None


def get_country(ip_address: str) -> str:
    if geoip_reader is None:
        return "N/A"
    try:
        response = geoip_reader.country(ip_address)

        return response.country.iso_code if response and response.country.iso_code else "N/A"
    except Exception:
        return "N/A"


# ========================== FUNÇÕES DE BD (SQLite) =========================
def initDB():
    if not os.path.exists(DB_NAME):
        print(f"Criando banco de dados: {DB_NAME}")
    else:
        print(f"Conectando ao banco de dados: {DB_NAME}")
    criarTabelasDB()


def criarTabelasDB():
    try:
        with sqlite3.connect(DB_NAME) as con:
            cur = con.cursor()
            # Logs HTTP/HTTPS
            cur.execute("""
                CREATE TABLE IF NOT EXISTS log_http (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp TEXT,
                    ip_src TEXT,
                    ip_dst TEXT,
                    port_dst TEXT,
                    country TEXT,
                    raw_line TEXT
                )
            """)
            # Logs SSH/auth
            cur.execute("""
                CREATE TABLE IF NOT EXISTS log_ssh (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp TEXT,
                    ip TEXT,
                    port TEXT,
                    country TEXT,
                    raw_line TEXT
                )
            """)
            # Password Vault
            cur.execute("""
                CREATE TABLE IF NOT EXISTS vault (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    url TEXT NOT NULL,
                    username TEXT NOT NULL,
                    enc_key BLOB NOT NULL,
                    nonce BLOB NOT NULL,
                    ciphertext BLOB NOT NULL
                )
            """)
            cur.execute("CREATE INDEX IF NOT EXISTS idx_vault_url ON vault(url);")
            con.commit()
    except Exception as e:
        print("Erro ao criar tabelas no DB:", e)


def inserirLogsHTTPNoDB(dados):
    try:
        with sqlite3.connect(DB_NAME) as con:
            cur = con.cursor()
            for item in dados:
                dia, mes, hora, ipSRC, ipDST, dPort, linhaCompleta = item
                timestamp = f"{dia}-{mes} {hora}"
                country = get_country(ipSRC)
                cur.execute("""
                    INSERT INTO log_http (timestamp, ip_src, ip_dst, port_dst, country, raw_line)
                    VALUES (?, ?, ?, ?, ?, ?)
                """, (timestamp, ipSRC, ipDST, dPort, country, linhaCompleta))
            con.commit()
    except Exception as e:
        print("Erro ao inserir logs HTTP no DB:", e)


def inserirLogsSSHNoDB(dados):
    try:
        with sqlite3.connect(DB_NAME) as con:
            cur = con.cursor()
            for item in dados:
                dia, mes, hora, ip, port, linhaCompleta = item
                timestamp = f"{dia}-{mes} {hora}"
                country = get_country(ip)
                cur.execute("""
                    INSERT INTO log_ssh (timestamp, ip, port, country, raw_line)
                    VALUES (?, ?, ?, ?, ?)
                """, (timestamp, ip, port, country, linhaCompleta))
            con.commit()
    except Exception as e:
        print("Erro ao inserir logs SSH no DB:", e)


# ========================== CARREGAR/SALVAR MENSAGENS ==========================
def carregarMensagens():
    global mensagens
    mensagens.clear()
    if os.path.exists(ARQ_MENSAGENS):
        with open(ARQ_MENSAGENS, 'r', encoding='utf-8', errors='ignore') as f:
            for linha in f:
                linha = linha.strip()
                if not linha:
                    continue
                partes = linha.split("|")
                if len(partes) >= 3:
                    msg_id = int(partes[0])
                    msg_data = partes[1]
                    msg_conteudo = "|".join(partes[2:])
                    mensagens.append({"id": msg_id, "data": msg_data, "conteudo": msg_conteudo})


def salvarMensagens():
    global mensagens
    with open(ARQ_MENSAGENS, 'w', encoding='utf-8') as f:
        for m in mensagens:
            linha = f"{m['id']}|{m['data']}|{m['conteudo']}\n"
            f.write(linha)


# ======================== 1) VPN  ===========================
def configurarVPN():
    while True:
        print("\n======= CONFIGURAÇÃO DE VPN =======")
        print("=>1 Instalar servidor VPN L2TP/IPSec")
        print("=>2 Instalar servidor VPN OpenVPN")
        print("=>3 Conectar-se a um servidor VPN L2TP/IPSec")
        print("=>4 Conectar-se a um servidor VPN OpenVPN")
        print("=>5 Voltar ao menu principal")

        opc = input("\n>>> ").strip()
        if opc == '1':
            instalarVPN_L2TP()
        elif opc == '2':
            instalarVPN_OpenVPN()
        elif opc == '3':
            conectarVPN_L2TP()
        elif opc == '4':
            conectarVPN_OpenVPN()
        elif opc == '5':
            break
        else:
            print("Opção inválida.")


def instalarVPN_L2TP():
    print("\nInstalando VPN L2TP/IPSec (exemplo). Ajuste para sua distro.")
    sleep(1)
    os.system("sudo apt-get update && sudo apt-get install -y strongswan xl2tpd")
    print("\nInstalação concluída.")


def instalarVPN_OpenVPN():
    print("\nInstalando VPN OpenVPN (exemplo). Ajuste para sua distro.")
    sleep(1)
    os.system("sudo apt-get update && sudo apt-get install -y openvpn")
    print("\nInstalação concluída.")


def conectarVPN_L2TP():
    print("\nConectando ao servidor VPN L2TP/IPSec (exemplo/placeholder).")
    server_ip = input("IP/host do servidor: ").strip()
    os.system(f"echo 'placeholder conexão L2TP/IPSec para {server_ip}'")


def conectarVPN_OpenVPN():
    print("\nConectando ao servidor VPN OpenVPN (exemplo).")
    caminho_ovpn = input("Caminho do arquivo .ovpn: ").strip()
    os.system(f"sudo openvpn --config {caminho_ovpn}")


# ====== 3) MENSAGENS ARQUIVADAS ======
def menuGerenciarMensagens():
    while True:
        print("\n========== MENSAGENS ARQUIVADAS ==========")
        print("=>1 Listar mensagens")
        print("=>2 Remover todas as mensagens")
        print("=>3 Download de todas as mensagens")
        print("=>4 Voltar ao menu principal")

        op = input("\n>>> ").strip()
        if op == '1':
            listarMensagens()
        elif op == '2':
            removerMensagens()
        elif op == '3':
            downloadMensagens()
        elif op == '4':
            break
        else:
            print("Opção inválida.")


def listarMensagens():
    global mensagens
    if not mensagens:
        print("Nenhuma mensagem encontrada.")
        return
    print("\n--- LISTAGEM DE MENSAGENS ---")
    for m in mensagens:
        print(f"ID: {m['id']} | Data: {m['data']} | Conteúdo: {m['conteudo']}")


def removerMensagens():
    global mensagens
    mensagens.clear()
    salvarMensagens()
    print("Todas as mensagens foram removidas com sucesso.")


def downloadMensagens():
    global mensagens
    if not mensagens:
        print("Nenhuma mensagem para baixar.")
        return

    destino = input("Caminho para salvar (ex.: /home/user/Desktop): ").strip()
    nome_arquivo = os.path.join(destino, "mensagens_download.txt")

    try:
        with open(nome_arquivo, "w", encoding="utf-8") as f:
            for m in mensagens:
                linha = f"ID={m['id']}  Data={m['data']}  Conteúdo={m['conteudo']}\n"
                f.write(linha)
        print(f"Download concluído. Arquivo salvo em: {nome_arquivo}")
    except Exception as e:
        print("Erro ao salvar arquivo:", e)


# ====== 4) PORT SCANNER (com PDF e CSV) ======
def portScanner():
    print("\n--------------- << PORT SCANNER >> ---------------")
    ip = input("IP do alvo [ex: 192.168.1.128]: ").strip()
    portoInicial = int(input("Porto inicial: "))
    portoFinal = int(input("Porto final: "))

    dataInicio = datetime.now().strftime("%d-%m-%Y %H:%M:%S")
    print("\nInício do Scanner:", dataInicio)
    print("IP alvo:", ip)
    print("Processando, aguarde...\n")

    portas_abertas = []
    try:
        for porto in range(portoInicial, portoFinal + 1):
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            socket.setdefaulttimeout(0.5)
            resultado = s.connect_ex((ip, porto))
            if resultado == 0:
                portas_abertas.append(porto)
                print(f"Porta aberta: {porto}")
            s.close()

        dataFim = datetime.now().strftime("%d-%m-%Y %H:%M:%S")
        print("\nScanner concluído em", dataFim)
        print("Portas abertas encontradas:", portas_abertas)

        # CSV
        opCsv = input("Gerar arquivo CSV dos resultados? [y/n]: ").strip().lower()
        if opCsv == 'y':
            gerarCSVPortScanner(ip, portoInicial, portoFinal, portas_abertas)

        # PDF
        opPdf = input("Gerar Relatório PDF? [y/n]: ").strip().lower()
        if opPdf == 'y':
            gerarRelatorioPortScannerPDF(ip, portoInicial, portoFinal, portas_abertas, dataInicio, dataFim)
            print("Relatório PDF gerado com sucesso.\n")

    except Exception as e:
        print("Erro no port scanner:", e)


def gerarCSVPortScanner(ip, pInicial, pFinal, portas):
    nome_csv = f"portScanner_{ip.replace('.', '-')}.csv"
    try:
        with open(nome_csv, 'w', encoding='utf-8', newline='') as f:
            writer = csv.writer(f)
            writer.writerow(["IP", "PortoInicial", "PortoFinal", "PortaAberta"])
            for p in portas:
                writer.writerow([ip, pInicial, pFinal, p])
        print(f"Arquivo CSV gerado: {nome_csv}")
    except Exception as e:
        print("Erro ao gerar CSV:", e)


def gerarRelatorioPortScannerPDF(ip, pInicial, pFinal, portas, dataInicio, dataFim):
    data_atual = datetime.now().strftime("%Y%m%d%H%M")
    nome_pdf = f"portScanner_{ip.replace('.', '-')}_{data_atual}.pdf"
    pdf = canvas.Canvas(nome_pdf)
    pdf.setFont("Helvetica", 12)

    pdf.drawString(400, 800, datetime.now().strftime("%d/%m/%Y %H:%M"))
    pdf.setFont("Helvetica-Bold", 18)
    pdf.drawString(200, 780, "Relatório Port Scanner")
    pdf.line(20, 770, 580, 770)

    pdf.setFont("Helvetica", 12)
    pdf.drawString(20, 740, f"IP Alvo: {ip}")
    pdf.drawString(300, 740, f"Portos: [{pInicial} - {pFinal}]")
    pdf.drawString(20, 720, f"Início: {dataInicio}")
    pdf.drawString(300, 720, f"Fim: {dataFim}")
    pdf.line(20, 700, 580, 700)

    y = 680
    for i, porta in enumerate(portas, start=1):
        pdf.drawString(20, y, f"{i}. Porta aberta: {porta}")
        y -= 20

    msg_final = f"Total de portas abertas: {len(portas)}"
    pdf.drawString(20, (y - 30), msg_final)
    pdf.save()
    print(f"Relatório PDF salvo em: {nome_pdf}")


# ====== 5) ANÁLISE DE LOGS DE SERVIÇOS (HTTP/SSH) ======
def analiseLogServicos():
    """
    Lê um log (ex.: /var/log/ufw.log), procura DPT=80 ou 443 e gera CSV/PDF.
    Insere no BD (log_http) com GeoIP2.
    """
    print("\n------- << ANALISE LOGS SERVIÇOS [HTTP/SSH] >> ---------\n")
    log_caminho = input("Caminho do arquivo de log (ex.: /var/log/ufw.log): ").strip()
    if not os.path.exists(log_caminho):
        print("Arquivo não encontrado:", log_caminho)
        return

    with open(log_caminho, 'r', encoding='utf-8', errors='ignore') as f:
        linhas = f.readlines()

    cabecalho = ["Dia", "Mes", "Hora", "IpSRC", "IpDST", "PortDST"]
    dados = []
    for linha in linhas:
        if "DPT=80" in linha or "DPT=443" in linha:
            col = linha.split()
            if len(col) < 3:
                continue
            mes = col[0]
            dia = col[1]
            hora = col[2]

            ipSRC = ""
            ipDST = ""
            dPort = ""

            for c in col:
                if "SRC=" in c:
                    ipSRC = c.split("=")[1]
                elif "DST=" in c:
                    ipDST = c.split("=")[1]
                elif "DPT=" in c:
                    dPort = c.split("=")[1]

            dados.append([dia, mes, hora, ipSRC, ipDST, dPort, linha.strip()])

    if not dados:
        print("Nenhuma linha encontrada com DPT=80 ou 443.")
        return

    inserirLogsHTTPNoDB(dados)

    opCsv = input("Gerar CSV dos logs de serviços? [y/n]: ").strip().lower()
    if opCsv == 'y':
        dadosParaCSV = [d[:6] for d in dados]
        gerarCSVLog("servicosHTTP", cabecalho, dadosParaCSV)

    opPdf = input("Gerar PDF dos logs de serviços? [y/n]: ").strip().lower()
    if opPdf == 'y':
        dadosParaPDF = [d[:6] for d in dados]
        gerarRelatorioLogServicosPDF("servicosHTTP", cabecalho, dadosParaPDF)
        print("Relatório PDF gerado com sucesso.")


def gerarCSVLog(nome, cabecalho, dados):
    csv_nome = f"{nome}.csv"
    try:
        with open(csv_nome, 'w', encoding='utf-8', newline='') as f:
            writer = csv.writer(f)
            writer.writerow(cabecalho)
            writer.writerows(dados)
        print(f"CSV gerado: {csv_nome}")
    except Exception as e:
        print("Erro ao gerar CSV:", e)


def gerarRelatorioLogServicosPDF(nome, cabecalho, dados):
    pdf_nome = f"{nome}.pdf"
    pdf = canvas.Canvas(pdf_nome, pagesize=landscape(letter))
    pdf.setLineWidth(.3)
    dataAtual = datetime.now().strftime("%d/%m/%Y %H:%M")
    pdf.setFont('Helvetica', 12)
    pdf.drawString(700, 570, dataAtual)
    pdf.setFont('Helvetica-Bold', 18)
    pdf.drawString(220, 550, 'Relatório Serviços HTTP/HTTPS')
    pdf.line(20, 530, 770, 530)

    pdf.setFont('Helvetica-Bold', 12)
    xCab = 20
    for c in cabecalho:
        pdf.drawString(xCab, 500, c)
        xCab += 100

    y = 480
    pdf.setFont('Helvetica', 12)
    for linha in dados:
        x = 20
        for valor in linha:
            pdf.drawString(x, y, str(valor))
            x += 100
        y -= 20
        if y < 40:
            pdf.showPage()
            pdf.setFont('Helvetica', 12)
            y = 550

    pdf.save()
    print(f"PDF gerado: {pdf_nome}")


# ====== 6) ANÁLISE LOGS AUTH (auth.log) ======
def analiseLogsAuth():
    """
    Filtra 'Failed password' do auth.log, gera CSV/PDF e insere no BD (log_ssh) com GeoIP2.
    """
    print("\n-------- << ANALISE LOG AUTH.LOG >> -----------\n")
    log_caminho = input("Caminho do auth.log (ex.: /var/log/auth.log): ").strip()
    if not os.path.exists(log_caminho):
        print("Arquivo não encontrado:", log_caminho)
        return

    with open(log_caminho, 'r', encoding='utf-8', errors='ignore') as f:
        linhas = f.readlines()

    dados = []
    cabecalho = ["Dia", "Mes", "Hora", "IP", "Porto"]
    re_ip = re.compile(r"\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}")

    for linha in linhas:
        if "Failed password" in linha:
            col = linha.split()
            if len(col) < 3:
                continue
            mes = col[0]
            dia = col[1]
            hora = col[2]

            ip_match = re.search(re_ip, linha)
            ip = ip_match.group(0) if ip_match else ""
            porto_match = re.search(r"port\s(\d+)", linha)
            porto = porto_match.group(1) if porto_match else ""

            dados.append([dia, mes, hora, ip, porto, linha.strip()])

    if not dados:
        print("Nenhuma entrada de 'Failed password' encontrada.")
        return

    inserirLogsSSHNoDB(dados)

    opCsv = input("Gerar CSV de logins falhados? [y/n]: ").strip().lower()
    if opCsv == 'y':
        dadosCSV = [d[:5] for d in dados]
        gerarCSVLog("loginfalhados", cabecalho, dadosCSV)

    opPdf = input("Gerar PDF de logins falhados? [y/n]: ").strip().lower()
    if opPdf == 'y':
        dadosPDF = [d[:5] for d in dados]
        gerarRelatorioLoginFalhadoPDF("loginfalhados", cabecalho, dadosPDF)
        print("Relatório PDF gerado com sucesso.")


def gerarRelatorioLoginFalhadoPDF(nome, cabecalho, dados):
    pdf_nome = f"{nome}.pdf"
    pdf = canvas.Canvas(pdf_nome, pagesize=landscape(letter))
    pdf.setLineWidth(.3)
    dataAtual = datetime.now().strftime("%d/%m/%Y %H:%M")
    pdf.setFont('Helvetica', 12)
    pdf.drawString(700, 570, dataAtual)
    pdf.setFont('Helvetica-Bold', 18)
    pdf.drawString(220, 550, 'Relatório de Logins Falhados (auth.log)')
    pdf.line(20, 530, 770, 530)

    pdf.setFont('Helvetica-Bold', 12)
    xCab = 20
    for c in cabecalho:
        pdf.drawString(xCab, 500, c)
        xCab += 100

    y = 480
    pdf.setFont('Helvetica', 12)
    for linha in dados:
        x = 20
        for valor in linha:
            pdf.drawString(x, y, str(valor))
            x += 100
        y -= 20
        if y < 40:
            pdf.showPage()
            pdf.setFont('Helvetica', 12)
            y = 550

    pdf.save()
    print(f"PDF gerado: {pdf_nome}")


# ======= CRIPTOGRAFIA DE FICHEIROS (backup) =======
def encrypt_file(password, in_filename, out_filename=None, chunksize=64*1024):
    """
    AES-CBC + PBKDF2 (PyCryptodomeX). Escreve: salt(16) + iv(16) + origsize(8) + ciphertext
    """
    if not out_filename:
        out_filename = in_filename + ".enc"

    salt = get_random_bytes(16)
    key = PBKDF2(password, salt, dkLen=32, count=100_000)

    iv = get_random_bytes(AES.block_size)
    cipher = AES.new(key, AES.MODE_CBC, iv)

    filesize = os.path.getsize(in_filename)

    with open(in_filename, 'rb') as infile, open(out_filename, 'wb') as outfile:
        outfile.write(salt)
        outfile.write(iv)
        outfile.write(filesize.to_bytes(8, 'big'))

        while True:
            chunk = infile.read(chunksize)
            if len(chunk) == 0:
                break
            elif len(chunk) % AES.block_size != 0:
                chunk += b' ' * (AES.block_size - len(chunk) % AES.block_size)
            outfile.write(cipher.encrypt(chunk))


def decrypt_file(password, in_filename, out_filename=None, chunksize=64*1024):
    if not out_filename:
        out_filename = in_filename + ".dec"

    with open(in_filename, 'rb') as infile:
        salt = infile.read(16)
        iv = infile.read(AES.block_size)
        origsize = int.from_bytes(infile.read(8), 'big')

        key = PBKDF2(password, salt, dkLen=32, count=100_000)
        cipher = AES.new(key, AES.MODE_CBC, iv)

        with open(out_filename, 'wb') as outfile:
            while True:
                chunk = infile.read(chunksize)
                if len(chunk) == 0:
                    break
                outfile.write(cipher.decrypt(chunk))
            outfile.truncate(origsize)


def backup():
    print("\n------------------ BACKUP ------------------")
    dirAlvo = input("Diretório alvo do backup (ex.: Documents): ").strip()
    dirAlvo = os.path.join(os.path.expanduser('~'), dirAlvo)

    pastaDestino = os.path.join(os.path.expanduser('~'), 'Desktop/backups')
    if not os.path.exists(pastaDestino):
        os.makedirs(pastaDestino, exist_ok=True)

    nomeFicheiro = "backup_" + datetime.now().strftime("%Y%m%d%H%M%S")
    ficheiroBackup = os.path.join(pastaDestino, nomeFicheiro)

    print("Processando, aguarde...")
    shutil.make_archive(ficheiroBackup, 'zip', dirAlvo)
    zip_path = ficheiroBackup + ".zip"

    password = input("Digite a senha para encriptar o backup: ").strip()

    encrypted_path = zip_path + ".enc"
    encrypt_file(password, zip_path, encrypted_path)
    os.remove(zip_path)

    try:
        os.chmod(encrypted_path, 0o600)
    except Exception:
        pass

    print("\nBackup concluído e encriptado.")
    print("Arquivo encriptado:", os.path.basename(encrypted_path))
    print("Local:", pastaDestino)
    print("Use a mesma senha para desencriptar e visualizar.")


def restaurarBackupEncriptado():
    print("\n----------- RESTAURAR BACKUP ENCRIPTADO -----------")
    enc_path = input("Caminho do arquivo .enc: ").strip()
    if not os.path.exists(enc_path):
        print("Arquivo não encontrado.")
        return

    password = input("Digite a senha de desencriptação: ").strip()
    zip_restaurado = enc_path[:-4] if enc_path.endswith(".enc") else enc_path + ".dec.zip"

    print("Desencriptando, aguarde...")
    decrypt_file(password, enc_path, zip_restaurado)
    print(f"Backup desencriptado salvo em: {zip_restaurado}")
    print("Para visualizar o conteúdo, extraia o ZIP normalmente.")


# ====== 8) CHAT (CLIENTE/SERVIDOR) ======
def menuChat():
    while True:
        print("\n==== MENU DE CHAT ====")
        print("=>1 Iniciar Servidor de Chat")
        print("=>2 Iniciar Cliente de Chat")
        print("=>3 Voltar ao menu principal")

        opc = input(">>> ").strip()
        if opc == '1':
            initServidorChat()
        elif opc == '2':
            initClienteChat()
        elif opc == '3':
            break
        else:
            print("Opção inválida.")


def initServidorChat():
    HOST = "127.0.0.1"
    PORT = 5000
    try:
        server_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        server_sock.bind((HOST, PORT))
        server_sock.listen(1)
        print(f"Servidor de chat aguardando conexões em {HOST}:{PORT}...")

        conn, address = server_sock.accept()
        print("Conexão estabelecida com:", address)

        while True:
            data = conn.recv(1024)
            if not data:
                print("Cliente encerrou a conexão.")
                break

            msg_cliente = data.decode("utf-8", errors="ignore")
            print(f"Cliente: {msg_cliente}")

            if msg_cliente.lower() == "exit":
                print("Cliente solicitou saída. Encerrando servidor...")
                break

            msg_servidor = input("Você (Servidor): ")
            conn.send(msg_servidor.encode("utf-8"))
            if msg_servidor.lower() == "exit":
                print("Encerrando servidor por comando local.")
                break

        conn.close()
        server_sock.close()
    except KeyboardInterrupt:
        print("\nServidor de chat interrompido manualmente.")
    except Exception as e:
        print("Erro no servidor de chat:", e)


def initClienteChat():
    server_ip = input("Digite o IP do servidor: ").strip()
    server_port = 5000

    try:
        client_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        client_sock.connect((server_ip, server_port))
        print(f"Conexão estabelecida com o servidor {server_ip}:{server_port}.")

        while True:
            msg_cliente = input("Você (Cliente): ")
            client_sock.send(msg_cliente.encode("utf-8"))
            if msg_cliente.lower() == "exit":
                print("Encerrando cliente...")
                break

            data = client_sock.recv(1024)
            if not data:
                print("Servidor encerrou a conexão.")
                break

            msg_servidor = data.decode("utf-8", errors="ignore")
            print(f"Servidor: {msg_servidor}")
            if msg_servidor.lower() == "exit":
                print("Servidor solicitou saída. Encerrando cliente...")
                break

        client_sock.close()
    except KeyboardInterrupt:
        print("\nCliente de chat interrompido manualmente.")
    except Exception as e:
        print("Erro no cliente de chat:", e)


# ========== 9) PORT KNOCKING (CLIENTE) ============
def portKnockingClient():
    print("\n======= CLIENTE PORT KNOCKING =======")
    server_ip = input("IP do servidor: ").strip()
    ports_sequence_str = input("Sequência de portas (ex.: 7000,8000,9000): ").strip()
    if not ports_sequence_str:
        print("Sequência de portas não fornecida.")
        return

    ports_sequence = [p.strip() for p in ports_sequence_str.split(",") if p.strip()]
    if not ports_sequence:
        print("Nenhuma porta válida na sequência.")
        return

    intervalo = input("Intervalo (segundos) entre cada knock (padrão=1): ").strip()
    try:
        intervalo = float(intervalo)
    except Exception:
        intervalo = 1.0

    print(f"\nKnockando no servidor {server_ip} nas portas {ports_sequence} ...")
    for port_str in ports_sequence:
        try:
            port = int(port_str)
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(1.0)
            s.connect_ex((server_ip, port))
            s.close()
            print(f"Knock enviado na porta {port}")
            time.sleep(intervalo)
        except Exception as e:
            print(f"Erro ao knockar a porta {port_str}: {e}")

    print("\nSequência de port knocks concluída.")


# ================== FUNÇÕES AUXILIARES ===================
def clearScreen():
    _ = system('cls' if name == 'nt' else 'clear')


def voltarOuContinuar():
    op = input("\nDeseja voltar ao menu principal? [y/n]: ").strip().lower()
    if op != 'y':
        print("Saindo do programa...")
        sys.exit()


# =========================================================
# =============== PASSWORD MANAGER INTEGRADO ===============
# =========================================================
PM_DIR = os.path.join(os.path.expanduser("~"), ".simple_pwmanager")
PM_PUBKEY_PATH = os.path.join(PM_DIR, "rsa_public.pem")
PM_PRIVKEY_ENC_PATH = os.path.join(PM_DIR, "rsa_private.enc")
PM_TOTP_SECRET_ENC_PATH = os.path.join(PM_DIR, "totp_secret.enc")


def pm_ensure_dir():
    os.makedirs(PM_DIR, exist_ok=True)
    try:
        os.chmod(PM_DIR, 0o700)
    except Exception:
        pass


def pm_derive_fernet_key(passphrase: str, salt: bytes) -> bytes:
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=200_000,
    )
    key = kdf.derive(passphrase.encode("utf-8"))
    return base64.urlsafe_b64encode(key)


def pm_encrypt_with_passphrase(data: bytes, passphrase: str) -> bytes:
    salt = os.urandom(16)
    fkey = pm_derive_fernet_key(passphrase, salt)
    return salt + Fernet(fkey).encrypt(data)


def pm_decrypt_with_passphrase(blob: bytes, passphrase: str) -> bytes:
    salt, ct = blob[:16], blob[16:]
    fkey = pm_derive_fernet_key(passphrase, salt)
    return Fernet(fkey).decrypt(ct)


def pm_generate_rsa_keypair():
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=3072)
    priv_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    pub_pem = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return priv_pem, pub_pem


def pm_init_keys_if_needed():
    pm_ensure_dir()
    if os.path.exists(PM_PUBKEY_PATH) and os.path.exists(PM_PRIVKEY_ENC_PATH):
        return

    print("[*] Password Manager: primeira execução — gerar chaves RSA (3072 bits).")
    p1 = getpass.getpass("Defina uma passphrase (para cifrar a chave privada): ")
    p2 = getpass.getpass("Confirme a passphrase: ")
    if p1 != p2 or len(p1) < 8:
        raise SystemExit("Passphrase inválida (mínimo recomendado: 8 chars) ou não coincide.")

    priv_pem, pub_pem = pm_generate_rsa_keypair()
    with open(PM_PUBKEY_PATH, "wb") as f:
        f.write(pub_pem)
    with open(PM_PRIVKEY_ENC_PATH, "wb") as f:
        f.write(pm_encrypt_with_passphrase(priv_pem, p1))

    try:
        os.chmod(PM_PUBKEY_PATH, 0o600)
        os.chmod(PM_PRIVKEY_ENC_PATH, 0o600)
    except Exception:
        pass

    print("[+] Chaves do Password Manager criadas em:", PM_DIR)


def pm_load_public_key():
    with open(PM_PUBKEY_PATH, "rb") as f:
        return serialization.load_pem_public_key(f.read())


def pm_load_private_key(passphrase: str):
    with open(PM_PRIVKEY_ENC_PATH, "rb") as f:
        enc_blob = f.read()
    try:
        priv_pem = pm_decrypt_with_passphrase(enc_blob, passphrase)
    except InvalidToken:
        raise ValueError("Passphrase incorreta para a chave privada.")
    return serialization.load_pem_private_key(priv_pem, password=None)


def pm_rsa_encrypt(pubkey, data: bytes) -> bytes:
    return pubkey.encrypt(
        data,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None
        ),
    )


def pm_rsa_decrypt(privkey, data: bytes) -> bytes:
    return privkey.decrypt(
        data,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None
        ),
    )


def pm_encrypt_record(pubkey, url: str, username: str, password: str):
    aes_key = AESGCM.generate_key(bit_length=256)
    aesgcm = AESGCM(aes_key)
    nonce = os.urandom(12)
    payload = json.dumps({"url": url, "username": username, "password": password}).encode("utf-8")
    aad = url.encode("utf-8")
    ciphertext = aesgcm.encrypt(nonce, payload, aad)
    enc_key = pm_rsa_encrypt(pubkey, aes_key)
    return enc_key, nonce, ciphertext


def pm_decrypt_record(privkey, url: str, enc_key: bytes, nonce: bytes, ciphertext: bytes) -> dict:
    aes_key = pm_rsa_decrypt(privkey, enc_key)
    aesgcm = AESGCM(aes_key)
    aad = url.encode("utf-8")
    pt = aesgcm.decrypt(nonce, ciphertext, aad)
    return json.loads(pt.decode("utf-8"))


def pm_init_totp_secret_if_needed(pubkey):
    if os.path.exists(PM_TOTP_SECRET_ENC_PATH):
        return
    secret = pyotp.random_base32()
    with open(PM_TOTP_SECRET_ENC_PATH, "wb") as f:
        f.write(pm_rsa_encrypt(pubkey, secret.encode("utf-8")))
    try:
        os.chmod(PM_TOTP_SECRET_ENC_PATH, 0o600)
    except Exception:
        pass

    issuer = "SimplePWManager"
    account = getpass.getuser()
    uri = pyotp.TOTP(secret).provisioning_uri(name=account, issuer_name=issuer)

    print("\n[+] 2FA configurado (primeira vez).")
    print("SECRET:", secret)
    print("URI   :", uri)
    print("Use o SECRET/URI no Google/Microsoft Authenticator.\n")


def pm_get_totp_secret(privkey) -> str:
    with open(PM_TOTP_SECRET_ENC_PATH, "rb") as f:
        enc = f.read()
    return pm_rsa_decrypt(privkey, enc).decode("utf-8")


def pm_require_2fa(privkey) -> bool:
    secret = pm_get_totp_secret(privkey)
    totp = pyotp.TOTP(secret)
    code = input("Introduza o código 2FA (TOTP, 6 dígitos): ").strip()
    return totp.verify(code, valid_window=1)


def pm_list_entries():
    with sqlite3.connect(DB_NAME) as con:
        cur = con.cursor()
        cur.execute("SELECT id, url, username FROM vault ORDER BY id;")
        rows = cur.fetchall()

    if not rows:
        print("[i] Sem registos.")
        return

    print("\nID | URL | USER")
    print("-" * 60)
    for rid, url, user in rows:
        print(f"{rid} | {url} | {user}")
    print()


def pm_create_entry(pubkey):
    url = input("URL: ").strip()
    username = input("User: ").strip()
    password = getpass.getpass("Pass: ")

    enc_key, nonce, ciphertext = pm_encrypt_record(pubkey, url, username, password)

    with sqlite3.connect(DB_NAME) as con:
        cur = con.cursor()
        cur.execute(
            "INSERT INTO vault(url, username, enc_key, nonce, ciphertext) VALUES(?,?,?,?,?)",
            (url, username, enc_key, nonce, ciphertext),
        )
        con.commit()
    print("[+] Registo criado.")


def pm_update_entry(pubkey):
    pm_list_entries()
    rid = input("ID a atualizar: ").strip()
    if not rid.isdigit():
        print("[!] ID inválido.")
        return
    rid = int(rid)

    with sqlite3.connect(DB_NAME) as con:
        cur = con.cursor()
        cur.execute("SELECT url, username FROM vault WHERE id=?", (rid,))
        row = cur.fetchone()
        if not row:
            print("[!] ID não encontrado.")
            return

        old_url, old_user = row

    print(f"Atual (URL={old_url}, USER={old_user})")
    new_url = input("Novo URL (enter para manter): ").strip() or old_url
    new_user = input("Novo USER (enter para manter): ").strip() or old_user
    new_pass = getpass.getpass("Novo PASS (enter para manter): ")

    if new_pass == "":
        if new_url != old_url:
            print("[!] Como o URL mudou, é necessário re-encriptar. Forneça a password no update.")
            return
        with sqlite3.connect(DB_NAME) as con:
            cur = con.cursor()
            cur.execute("UPDATE vault SET url=?, username=? WHERE id=?", (new_url, new_user, rid))
            con.commit()
        print("[+] Registo atualizado (sem alterar password).")
        return

    enc_key2, nonce2, ciphertext2 = pm_encrypt_record(pubkey, new_url, new_user, new_pass)
    with sqlite3.connect(DB_NAME) as con:
        cur = con.cursor()
        cur.execute(
            "UPDATE vault SET url=?, username=?, enc_key=?, nonce=?, ciphertext=? WHERE id=?",
            (new_url, new_user, enc_key2, nonce2, ciphertext2, rid),
        )
        con.commit()
    print("[+] Registo atualizado (com password).")


def pm_delete_entry():
    pm_list_entries()
    rid = input("ID a apagar: ").strip()
    if not rid.isdigit():
        print("[!] ID inválido.")
        return
    rid = int(rid)

    with sqlite3.connect(DB_NAME) as con:
        cur = con.cursor()
        cur.execute("DELETE FROM vault WHERE id=?", (rid,))
        con.commit()
    print("[+] Registo apagado (se existia).")


def pm_consult_entry(privkey):
    pm_list_entries()
    rid = input("ID a consultar: ").strip()
    if not rid.isdigit():
        print("[!] ID inválido.")
        return
    rid = int(rid)

    print("[*] 2FA obrigatório para consultar passwords.")
    if not pm_require_2fa(privkey):
        print("[!] 2FA inválido.")
        return

    with sqlite3.connect(DB_NAME) as con:
        cur = con.cursor()
        cur.execute("SELECT url, enc_key, nonce, ciphertext FROM vault WHERE id=?", (rid,))
        row = cur.fetchone()

    if not row:
        print("[!] ID não encontrado.")
        return

    url, enc_key, nonce, ciphertext = row
    try:
        data = pm_decrypt_record(privkey, url, enc_key, nonce, ciphertext)
    except Exception:
        print("[!] Falha ao decifrar (chave errada ou dados corrompidos).")
        return

    print("\n--- REGISTO ---")
    print("URL :", data["url"])
    print("USER:", data["username"])
    print("PASS:", data["password"])
    print("--------------\n")


def password_manager_menu():
    pm_init_keys_if_needed()

    passphrase = getpass.getpass("Passphrase da chave privada RSA (Password Manager): ")
    try:
        privkey = pm_load_private_key(passphrase)
    except ValueError as e:
        print(str(e))
        return

    pubkey = pm_load_public_key()
    pm_init_totp_secret_if_needed(pubkey)

    while True:
        print("\n=== PASSWORD MANAGER (RSA + AES-GCM + 2FA) ===")
        print("1) Criar registo")
        print("2) Atualizar registo")
        print("3) Apagar registo")
        print("4) Consultar registo (exige 2FA)")
        print("5) Listar registos (sem mostrar passwords)")
        print("0) Voltar")
        opt = input("Escolha: ").strip()

        if opt == "1":
            pm_create_entry(pubkey)
        elif opt == "2":
            pm_update_entry(pubkey)
        elif opt == "3":
            pm_delete_entry()
        elif opt == "4":
            pm_consult_entry(privkey)
        elif opt == "5":
            pm_list_entries()
        elif opt == "0":
            break
        else:
            print("[!] Opção inválida.")


# ======================= MAIN ============================
def main():
    initDB()
    carregarMensagens()

    while True:
        clearScreen()
        print("==============================================")
        print("       SEGURANÇA INFORMÁTICA (SI)             ")
        print("==============================================")
        print("\n---------------- MENU PRINCIPAL --------------\n")
        print("=>1  PORT SCANNER")
        print("=>2  ANALISE LOGS SERVIÇOS [HTTP/SSH]")
        print("=>3  ANALISE LOGS [auth.log]")
        print("=>4  BACKUP (ZIP + CRIPTOGRAFIA)")
        print("=>5  VPN (Instalar/Conectar)")
        print("=>6  MENSAGENS ARQUIVADAS (listar/remover/download)")
        print("=>7  CHAT (Servidor/Cliente)")
        print("=>8  CLIENTE PORT KNOCKING (abrir acesso SSH)")
        print("=>9  RESTAURAR BACKUP ENCRIPTADO")
        print("=>10 PASSWORD MANAGER (RSA + AESGCM + 2FA)")
        print("=>11 SAIR")

        op = input("\n>>> ").strip()
        if op == '1':
            portScanner()
            voltarOuContinuar()
        elif op == '2':
            analiseLogServicos()
            voltarOuContinuar()
        elif op == '3':
            analiseLogsAuth()
            voltarOuContinuar()
        elif op == '4':
            backup()
            voltarOuContinuar()
        elif op == '5':
            configurarVPN()
        elif op == '6':
            menuGerenciarMensagens()
        elif op == '7':
            menuChat()
        elif op == '8':
            portKnockingClient()
            voltarOuContinuar()
        elif op == '9':
            restaurarBackupEncriptado()
            voltarOuContinuar()
        elif op == '10':
            password_manager_menu()
            voltarOuContinuar()
        elif op == '11':
            print("Saindo do programa...")
            sys.exit()
        else:
            print("Opção inválida.")
            sleep(1)


if __name__ == "__main__":
    main()
