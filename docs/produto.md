# Triagem de log SSH como produto

## Problema

Quem cuida de um servidor Linux exposto vê centenas de senhas erradas no log e não sabe responder duas coisas: alguém conseguiu entrar? O que faço agora?

## Para quem

- Quem cuida de poucos servidores Linux e não tem um SOC.
- Analista júnior aprendendo triagem.

## O que resolve

Lê um arquivo de log e entrega um relatório em português: o que foi visto por endereço, o veredito, os próximos passos, quanto do arquivo foi entendido e os limites. Como rodar: [README](../README.md).

## O que não resolve

Não é SIEM, não monitora em tempo real e não bloqueia. Wazuh e fail2ban já fazem detecção e bloqueio. Não vê ataque lento, ataque dividido entre muitos endereços nem senha roubada usada de outro endereço. Um resultado “nada acima do limite” não diz que ninguém entrou.

## Como vira serviço

A Borges Segura TI atende pequenas empresas (5 a 20 computadores) em Goiânia com diagnóstico e planos mensais, principalmente Microsoft 365, backup, e-mail e firewall. A maioria **não tem** servidor Linux com SSH. Por isso isto não é uma oferta principal: é um item opcional do diagnóstico, quando o cliente tem um servidor Linux ou VPS.

**Entregaria:** o relatório do período combinado, uma conversa explicando o resultado e a lista de ajustes recomendados no SSH.

**Não promete:** monitoramento 24x7, detecção garantida, resposta a incidentes nem conformidade com a LGPD.

**Exige autorização por escrito** do responsável pelo servidor, porque o log contém endereços IP e nomes de usuário. A autorização diz qual servidor, qual período, quem recebe o relatório e quando o log é apagado.

## O que o recrutador vê em 30 segundos

Uma frase sobre o que a ferramenta faz, a imagem de um relatório real gerado por ela e três comandos para rodar. Abaixo, a evidência do Wazuh e os limites declarados.

### Perguntas de entrevista que preciso saber responder

Sem respostas prontas aqui: estudar o arquivo e explicar com as próprias palavras.

| Pergunta | Onde estudar |
| :--- | :--- |
| Como o programa sabe que o invasor entrou? Quando ele erra? | `scripts/demo.py`, função `classify` |
| Por que um nome de usuário é um dado perigoso? | `scripts/demo.py`, `HEADER`, `FAILED` e `split_lines` |
| Por que “Invalid user” não conta para o limite? | `scripts/demo.py`, `scan`; `detections/sigma-ssh-bruteforce.yml` |
| O que a política CSP do relatório impede? | `scripts/report.py`, função `page` |
| Por que o limite é 5 em 5 minutos, e o que passa por baixo? | `detections/README.md` |
| O que a regra 100002 não detecta no meu servidor hoje? | `docs/deploy-100002-load-order.md` |

### Exercício à mão, sem IA

Mude o `THRESHOLD` em `scripts/demo.py` para 3 e depois para 10. Rode os quatro logs de exemplo, anote o que mudou de veredito e explique a troca entre alarme falso (usuário que errou a senha) e ataque que passa despercebido. Desfaça a mudança no final.

## Métrica de sucesso

**Meta** (ainda não medida): pelo menos 4 de 5 testadores geram o relatório em menos de 5 minutos sem ajuda, e pelo menos 4 de 5 respondem certo nos dois exemplos.

**Resposta certa** (não mostrar ao testador antes): no `scenario-compromise-auth.log`, houve um login depois das falhas e pode ser invasão, mas o log não prova quem entrou; no `sample-auth.log`, houve tentativa e não aparece login desse endereço.

## Roteiro de teste (3 a 5 pessoas)

**Aviso ao testador:** não envie logs reais, senhas nem dados pessoais. Use só os exemplos do repositório. O retorno vai direto para o autor ou em uma [issue no GitHub](https://github.com/natannn14/blue-team-soc-lab/issues/new?template=feedback.md), que é pública.

### Tarefas

1. Seguindo o README, gere o relatório. Anote o tempo.
2. Abra o relatório de dois exemplos, `evidence/scenario-compromise-auth.log` e `evidence/sample-auth.log` (`python3 scripts/report.py ARQUIVO`). Diga, para cada um, se alguém entrou.
3. Diga o que você faria em seguida.
4. Encontre um limite da ferramenta.

### Perguntas

1. O que este relatório está dizendo?
2. O que fez você chegar a essa resposta?
3. Houve algum momento em que você ficou em dúvida? Qual?
4. O que você esperava encontrar e não encontrou?
5. O que você faria diferente depois de ler?

### Resultados (anônimos)

| Testador | Relatório em menos de 5 min sem ajuda | Acertou os dois exemplos | Próximo passo citado | Limite encontrado | Observações |
| :--- | :--- | :--- | :--- | :--- | :--- |
| T1 | | | | | |
| T2 | | | | | |
| T3 | | | | | |
| T4 | | | | | |
| T5 | | | | | |
