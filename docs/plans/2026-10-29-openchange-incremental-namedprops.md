# OpenChange — continuidade incremental de propriedades nomeadas — Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development to implement this plan task-by-task **somente após aprovação do usuário**. Steps use checkbox (`- [ ]`) syntax for tracking. Aplicar ponytail:ponytail em modo full. Não executar os passos de commit das skills: o usuário exige autorização separada.

**Goal:** Completar as fronteiras de leitura e inicialização das propriedades nomeadas, aproveitando as correções existentes, sem iniciar um novo servidor ou reescrever o OpenChange.

**Architecture:** Preservar libmapi, RPC/ROP, libmapistore, os backends LDB/MySQL e as migrações Python. Reutilizar os helpers de Unicode, talloc, leitores SQL e recuperação de sessão existentes. Mudanças pequenas, testes de regressão por fronteira e duas revisões independentes por tarefa.

**Tech Stack:** C/C++, Samba/PIDL, LDB/TDB/talloc/tevent, MariaDB/Connector C, Python 3 e unittest, biblioteca Check, Make/Autoconf, GitHub Actions existentes.

**Spec:** Solicitação do usuário reproduzida em [Contrato](#contrato); decisões preservadas em [laboratório](../../doc/TEST_LAB_PLAN.md), [readiness](../../doc/TEST_SERVER_READINESS.md), [upgrade SQL](../../doc/NAMED_PROPERTIES_UPGRADE.md) e [modernização](../../doc/MODERNIZATION.md).

**Estado do plano:** proposta para revisão. Nenhuma tarefa de implementação autorizada ou iniciada nesta rodada.

## Contrato

- Nesta primeira execução: somente reconhecimento e planejamento; aguardar aprovação para implementar.
- Preservar integralmente o trabalho existente; não sobrescrever, reverter nem apagar arquivos existentes.
- Não executar comandos destrutivos. Não criar commits, merges, pushes ou PRs sem autorização explícita, inclusive pelos subagentes.
- Executar depois da aprovação com implementadores e revisores separados; dependências em sequência; paralelismo apenas com independência e isolamento demonstrados.
- Cada tarefa inclui arquivos, dependências, implementação, testes e critérios de aceitação. TDD quando aplicável; não afirmar sucesso sem evidências.
- Ponytail full: dependências existentes, menor mudança completa, nenhuma abstração ou refatoração fora do escopo; manter segurança, validação e tratamento de erros.

## Global Constraints

- Base reconhecida: `42c5fbc4f43a53e63586d85a7b1568cb615abe96`, branch `main`. Antes de implementar, repetir `git status`; novas mudanças do usuário são preservadas e exigem reconciliar o plano.
- Não implementar em `main`: preparar um worktree de integração isolado em `.build/worktrees/`, já coberto pelo `.gitignore`; nenhuma criação de worktree nesta fase de planejamento.
- Não mudar assinaturas exportadas, estruturas de protocolo, IDL, layout persistente ou números de versão das migrações neste ciclo. Não renumerar IDs existentes.
- Preservar resultados válidos, ownership de talloc e os comportamentos legados explicitados nas tarefas. Corrigir entradas inválidas sem publicar saídas parciais.
- Manter o esquema SQL v3, IDs persistidos entre `0x8000` e `0xfffe`, novas alocações entre `0x8001` e `0xfffe`, advisory lock de cinco segundos e reconexão desabilitada durante identificação/encerramento de sessão.
- Reaproveitar `get_utf8_utf16_conv_length`, `GUID_from_string`, `select_first_uint` e `disconnect_failed_transaction`. Não introduzir framework de pool, parser Unicode, ORM ou dependência nova.
- SQL ao vivo somente em endpoint descartável explicitamente selecionado por `OPENCHANGE_TEST_MYSQL_SOCKET` ou `OPENCHANGE_TEST_MYSQL_HOST`; nunca usar configuração de produção como fallback.
- Não iniciar AD, Samba, SMTP, SOGo ou Outlook nesta execução. Nenhuma alteração no servidor existente ou configuração global de Codex/SSH/sistema.
- Aprovar o plano autoriza a execução técnica proposta, não commits, merges, pushes, PRs, publicação ou implantação. Não apagar worktrees, relatórios ou planos automaticamente.

## Review Focus

1. Nome LDB com Unicode de quatro bytes ou UTF-8 inválido: tamanho UTF-16 correto, sem truncar o campo de oito bits — tarefa 1.
2. Registro LDB incompleto, ambíguo ou falha de alocação: erro controlado e saída NULL, sem crash ou vazamento — tarefa 1.
3. ROP reversa com contagem e ponteiro inconsistentes, falta de contexto ou falta de memória: resposta determinística e sem array parcial — tarefa 2.
4. Banco SQL existente com versão antiga/ausente ou erro de consulta: não publicar backend que depende silenciosamente do esquema v3 — tarefa 3.
5. GET_LOCK adquirido com falha de leitura do resultado, seguida de limpeza malsucedida: recuperar somente a própria sessão e nunca terminar uma sessão já ocupada antes da tentativa — tarefa 4.

---

## Reconhecimento realizado

### Git e instruções

- Checkout inicialmente limpo: nenhum arquivo rastreado modificado, nada em staging e nenhum não rastreado. `main` e o tracking local `origin/main` apontam para `42c5fbc4`; não foi feito fetch, commit ou push.
- Não foi encontrado `AGENTS.md` no repositório fora dos artefatos ignorados, no diretório pai pesquisado ou nos ancestrais consultados. `.agents/` e `.codex/` estão vazios. Instruções do usuário permanecem vinculantes.
- Últimos marcos: `f3b26ed9` consolidou esquema/constraints/instalação; `42c5fbc4` recupera sessão após falha de rollback. Não repetir essas implementações.
- O diretório `docs/plans/` não existia. Este plano é o único arquivo novo pretendido; documentos existentes em `doc/` não foram alterados.

### Arquitetura e dependências

| Área | Arquivos/diretórios | Responsabilidade e situação |
| --- | --- | --- |
| Cliente/protocolo | `libmapi/`, `exchange.idl`, `ndr_mapi.c`, `gen_ndr/` gerado | API MAPI, propriedade/IDSET e serialização; build e testes focados recuperados |
| Integração Samba/RPC | `mapiproxy/dcesrv_mapiproxy.c`, `mapiproxy/servers/default/` | NSPI, EMSMDB, RFR e RPC assíncrono; auth/ownership e falhas com cobertura isolada |
| Armazenamento abstrato | `mapiproxy/libmapistore/`, `mapiproxy/libmapiproxy/backends/` | API/loader, metadados e índices; não equivale a um backend de conteúdo de caixas |
| Propriedades nomeadas | `mapiproxy/libmapistore/backends/namedprops_*.c`, `mapistore_namedprops.c` | criação transacional, IDs, lookup, cancelamento e recuperação; leituras reversas LDB ainda menos protegidas que MySQL |
| SQL/provisionamento | `mapiproxy/util/mysql.c`, `python/openchange/migration/`, `setup/` | escape/resultados, esquema v3 e constraints, carga sem colisões; ambiguidades legadas recusadas |
| Plugins | `mapiproxy/modules/mpm_pack.c`, `mpm_cache*.c` | testes de parser/arquivos/processos; cache ainda sem qualificação de integração/identidade completa |
| Entrega | `Makefile`, `script/check_install.py`, `.github/workflows/modernization.yml` | DESTDIR, manifesto, carregamento e remoção validados; não é uma implantação funcional |
| Legado pendente | `pyopenchange/`, `mapiproxy/services/`, `qt/` | bindings Python 2, RPC/HTTP/web e interfaces antigas não estão recuperados integralmente |

O baseline documentado é Debian 13, GCC 14, Python 3.13, Samba/PIDL 4.22.10 e MariaDB 11.8.6; isso descreve evidência de compatibilidade, não certificação de segurança. Check é usado nos testes C legados; os harnesses de modernização usam asserts/checks existentes. Nanomsg e libmemcached permanecem dependências dos módulos pertinentes.

### Concluído, parcial e pendente

- **Concluído no subconjunto testado:** compilação nativa, serialização e fronteiras selecionadas, migrações Python, named properties SQL v3, lock/rollback/recuperação da sessão, seed sem colisões, instalação e desinstalação isoladas.
- **Parcial:** completude das ROPs, validação reversa LDB, migração física em bancos legados, recuperação de todos os caminhos de início de transação, isolamento/integridade do cache e ABI privada de Samba.
- **Pendente de produto:** backend de conteúdo das caixas, integração de envio/recebimento, AD real, autenticação de rede, transporte HTTP e Autodiscover para clientes-alvo, Outlook, operação/backup/restore. O plugin de notificação Dovecot não fornece armazenamento de mensagens; o SOGo 5.12 informado não é tratado como fornecedor de backend OpenChange.
- O marco de 40% continua não atingido segundo `doc/TEST_SERVER_READINESS.md`. Não recalcular percentuais a partir da quantidade de testes.

### Evidências desta rodada e limites

- `git status`, `git diff --stat`, `git diff --check`, arquivos não rastreados e histórico inspecionados; nenhum diff inicial.
- Executado agora: `PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest discover -s testsuite/modernization -p test_doctor.py -v`: **8 testes, todos passaram**.
- `doctor.py --json` no PATH padrão mostrou ferramentas ausentes, sem instalar nada. Com o wrapper existente `/tmp/openchange-build-tools/run.py`, o inventário mostrou **29 checks OK e 1 unverified**: Samba instalado 4.22.10 versus baseline histórico 4.1.18 no script legado. Não alterar esse baseline apenas para tornar o inventário verde.
- A consulta pública da [CI 40919183521](https://github.com/R4P0S1T0/openchange-next/actions/runs/40919183521) confirmou `completed/success` para o HEAD reconhecido. O workflow contém quatro jobs: native, tooling 3.11, tooling 3.13 e runtime Python/SQL.
- Os 17 alvos nativos, 40 testes de ferramentas (um skip local), 28 testes de runtime, SQL ao vivo, sanitizadores e instalação isolada são **evidências anteriores/documentadas e da CI**; não foram reexecutados integralmente nesta rodada.
- Não foram feitos build, regeneração, migração, start de banco/servidor, teste Outlook ou alteração de código. Achados abaixo vêm de inspeção; os testes vermelhos ainda deverão reproduzi-los.

## Abordagem proposta e alternativas

Continuar primeiro as propriedades nomeadas é a proposta deste plano: são quatro fronteiras pequenas ligadas aos commits existentes, com harnesses reutilizáveis. Uma reescrita do pool ampliaria o risco sem ser necessária para esses casos. Implementar armazenamento e transporte Outlook juntos exigiria decisões de produto e specs próprias; não cabe disfarçá-los como refatoração deste ciclo. Nenhuma dessas escolhas é apresentada como decisão já aprovada pelo usuário.

## Arquivos e ordem de execução

| Tarefa | Arquivos de implementação/teste | Dependência | Entrega |
| --- | --- | --- | --- |
| 1 | `mapiproxy/libmapistore/backends/namedprops_ldb.c`; `testsuite/modernization/namedprops_smoke.c`; `testsuite/libmapistore/mapistore_namedprops_tdb.c` apenas para cobertura compatível | nenhuma | leitura reversa LDB validada e Unicode correto |
| 2 | `mapiproxy/servers/default/emsmdb/oxcprpt.c`; `testsuite/modernization/namedprops_smoke.c` | 1 | `GetNamesFromIDs` seguro nas fronteiras de ponteiro/alocação |
| 3 | `mapiproxy/libmapistore/backends/namedprops_mysql.c`; `testsuite/modernization/mysql_smoke.c`; `testsuite/modernization/mysql_live_smoke.c`; `doc/NAMED_PROPERTIES_UPGRADE.md` | nenhuma funcional; executar após 2 por simplicidade | inicialização respeita requisito documentado de esquema v3 |
| 4 | os mesmos três arquivos C da tarefa 3; `doc/NAMED_PROPERTIES_UPGRADE.md` | 3 por compartilhamento de arquivos | recuperação de falha na limpeza do início de transação |
| 5 | `.github/workflows/modernization.yml` somente se houver cobertura ausente; `doc/MODERNIZATION.md`; `testsuite/README.md` | 1–4 | evidências e documentação consolidadas |

Ordem padrão: **1 → 2 → 3 → 4 → 5**. As tarefas 1 e 3 são logicamente independentes, mas não há necessidade de paralelizar implementadores neste ciclo. Revisores são somente leitura e podem atuar separadamente sobre o mesmo snapshot congelado. Nenhum arquivo novo de produto é necessário.

### Task 1: Validar leitura reversa LDB

**Interfaces:** consumir `mapistore_namedprops_get_nameid(...)` e o callback existente `get_nameid(struct namedprops_context *, uint16_t, TALLOC_CTX *, struct MAPINAMEID **)`; produzir a mesma assinatura e ownership. `get_nameid_type(...)` permanece fora deste patch, exceto se um teste demonstrar dependência indispensável.

**Observação:** hoje há `strlen(cn) * 2 + 2`, validação do ponteiro errado após leitura de objectClass e uso sem checagem de algumas alocações/GUID. O teste deve estabelecer quais entradas reproduzem o defeito.

- [ ] Acrescentar ao harness existente `ldb_reverse_name_checks(TALLOC_CTX *ctx)`, chamado por `main`: `café` devolve `NameSize == 10`, `😀` devolve `NameSize == 6`, ASCII com 126 caracteres devolve 254; 127 caracteres ASCII e UTF-8 truncado não publicam nome.
- [ ] Acrescentar fixtures de GUID inválido, objectClass ausente/desconhecido, cn ausente, `mappedId` duplicado e LID `0x100000000`; exigir `MAPISTORE_ERR_INVALID_DATA` e `*nameidp == NULL`. LID `0xffffffff` deve continuar representável. Falha de alocação via a técnica talloc existente deve retornar `MAPISTORE_ERR_NO_MEMORY` sem saída parcial.
- [ ] Rodar `make check-namedprops` e registrar a falha reproduzida antes de corrigir. Se algum caso já passar, registrar esse fato e não inventar uma alteração para ele.
- [ ] Ajustar somente `get_nameid`: validar parâmetros, resultado único, campos, GUID e conversão numérica; usar `get_utf8_utf16_conv_length` antes de converter para oito bits; publicar a árvore talloc apenas no sucesso. Manter `MAPISTORE_ERROR` para mapeamento ausente, pois esse é o contrato LDB legado exercitado pela suíte, sem uniformizar códigos oportunisticamente.
- [ ] Rodar `make check-namedprops check-emsmdb`; checar string ainda válida depois da liberação do contexto de busca e ownership sob o contexto do chamador; executar o harness com ASan/UBSan conforme a validação comum.
- [ ] Entregar diff e evidências aos dois revisores. Aceitação: nenhum crash/saída parcial para os casos acima, tamanhos corretos e roundtrip válido preservado; nenhum parser/abstração novo.

### Task 2: Proteger GetNamesFromIDs sem mudar respostas válidas

**Interfaces:** consumir o callback da tarefa 1; preservar a assinatura de `EcDoRpc_RopGetNamesFromIDs(...)` e o contrato de `libmapiserver_RopGetNamesFromIDs_size(...)`. Não alterar IDL nem essa calculadora de tamanho.

- [ ] Criar no harness `get_names_from_ids_checks(TALLOC_CTX *ctx)`: contagem positiva com `PropertyIds == NULL` deve responder `MAPI_E_INVALID_PARAMETER`; ausência de `mstore_ctx/nprops_ctx` deve retornar `MAPI_E_NOT_INITIALIZED`; falha da alocação do array deve responder `MAPI_E_NOT_ENOUGH_MEMORY` com `count == 0` e `nameid == NULL`.
- [ ] Fixar testes de compatibilidade: contagem zero continua sucesso com zero entradas; IDs comuns `< 0x8000` mantêm o mapeamento PS_MAPI atual; nome conhecido mantém GUID/kind/LID/string; erro de lookup por propriedade mantém o marcador legado `ulKind == 0xff`, com o restante da entrada inicializado. Não redefinir a semântica dos erros por propriedade neste ciclo.
- [ ] Rodar `make check-namedprops` e registrar a falha antes da implementação.
- [ ] Ajustar somente o corpo da ROP: conferir contexto/array, inicializar resposta e alocação, conferir retorno do alocador e manter strings sob uma árvore talloc que sobreviva à resposta. Calcular `size` também nos erros tratados, sem dereferenciar um array inexistente.
- [ ] Rodar `make check-namedprops check-emsmdb check-ndr-modernization`; conferir cabeçalhos, contagens, tamanho calculado e lifetime das strings. Revalidar com ASan/UBSan.
- [ ] Submeter às duas revisões. Aceitação: não alterar tráfego válido, não esconder OOM da alocação do array como sucesso e não expandir para correções de outras ROPs.

### Task 3: Impedir publicação silenciosa de backend SQL legado

**Interfaces:** adicionar apenas `static enum mapistore_error validate_namedprops_schema(MYSQL *conn)` em `namedprops_mysql.c`; consumir o leitor `select_first_uint`. O inicializador público mantém assinatura e retorna `MAPISTORE_ERR_DATABASE_INIT` em esquema não suportado; nunca publica `*nprops_ctx` em falha.

**Política proposta, sujeita à aprovação do plano:** exigir a versão documentada **3** em `migrations` para app `named_properties`. Aceitar uma tabela v2 sem checar migração contraria o procedimento existente. Versão futura desconhecida é recusada, não presumida compatível. O indicador de versão não substitui uma auditoria física das constraints; `--fake` não certifica o schema.

- [ ] Acrescentar testes no harness MySQL para tabela existente com versão 3, 2, ausência de registro/tabela de migrações, NULL, texto inválido, versão futura 4 e falha de leitura. Version 3 deve ser aceita; os demais casos devem falhar sem publicar contexto e sem executar DDL no banco existente.
- [ ] Exercitar o inicializador real com driver substituído e lpcfg, reaproveitando o harness; substituir apenas a ponte de migração Python e diagnósticos necessários. Distinguir o fluxo de banco novo, cuja criação por migração existente permanece autorizada e precisa ser validada ao final.
- [ ] Rodar `make check-mysql-utils` e registrar a reprodução de aceitação indevida do legado.
- [ ] Consultar `SELECT MAX(version) FROM migrations WHERE app='named_properties'` no helper, conferir resultado igual a 3 e chamar a validação depois da criação existente e antes de publicar o contexto. Inicializar a saída como NULL, preservar limpeza de temporários e não alterar o pool. Não adicionar migração automática de tabelas existentes.
- [ ] Adicionar cenário real de versões ausente/2/3 no `mysql_live_smoke.c` e rodar `make check-mysql-live` contra endpoint descartável. A suíte Python de migrações continua responsável por testar as constraints reais do v3; não substituir essa prova por um mock de versão.
- [ ] Atualizar o procedimento de upgrade e obter as duas aprovações. Aceitação: v3 funciona, legado falha com diagnóstico sem credenciais, banco existente não é alterado na inicialização e não há assinatura/configuração nova.

### Task 4: Recuperar limpeza malsucedida do início de transação

**Interfaces:** preservar `transaction_start(struct namedprops_context *)`; reutilizar `transaction_unlock(...)` e `disconnect_failed_transaction(MYSQL *) -> bool` já existentes. Se necessário mover a definição do helper para antes do primeiro uso, sem criar outro serviço/abstração de recuperação.

- [ ] No driver substituído, simular especificamente GET_LOCK adquirido com falha ao ler **esse** resultado, seguido de RELEASE_LOCK malsucedido. Não usar uma falha global que encerre o teste antes da aquisição. A sessão própria deve ter tentativa de término, o handle deve continuar válido e o início deve retornar erro.
- [ ] Cobrir START TRANSACTION falhando depois da aquisição e da falha de limpeza; término malsucedido mantém diagnóstico de recuperação manual. Cobrir também os controles: timeout limpo, lock pré-existente na mesma sessão e falha de lookup anterior à aquisição não podem terminar a sessão ocupada. Preservar a cobertura existente de IDs SQL acima de 32 bits.
- [ ] Rodar `make check-mysql-utils` e registrar o teste vermelho para o resultado de limpeza ignorado.
- [ ] Conferir o retorno de `transaction_unlock` nos caminhos de falha do início. Apenas se essa limpeza falhar, tentar o helper de término próprio com reconexão desabilitada na identificação. Restaurar a política de reconexão ao sair, registrar falhas e sempre retornar o erro original de início; não fazer COMMIT nem publicar IDs.
- [ ] Estender a injeção do teste SQL ao vivo para uma falha de START depois de adquirir a trava e uma falha simulada de RELEASE_LOCK; uma segunda conexão deve observar liberação e um chamador deve conseguir reutilizar o handle após reconnect. Não interromper outras sessões nem reiniciar o servidor.
- [ ] Rodar `make check-mysql-utils check-namedprops`, `make check-mysql-live` e sanitizadores focados. Atualizar recuperação documentada e passar pelas duas revisões. Aceitação: falha recuperável não prende a sessão desnecessariamente; falha irrecuperável continua conservadora, explícita e sem uso de ponteiro liberado.

### Task 5: Consolidar evidências e preparar próximo corte

**Interfaces:** consumir somente os diffs aprovados e relatórios das tarefas 1–4; preservar alvos Make e workflow. Não adicionar runner próprio, infraestrutura de containers ou outra ferramenta de testes.

- [ ] Confirmar que os casos adicionados são chamados pelos harnesses e pelos jobs existentes. Alterar `.github/workflows/modernization.yml` somente se houver um novo alvo indispensável sem cobertura; os alvos propostos já estão presentes.
- [ ] Rodar a matriz comum abaixo sobre o mesmo snapshot que será revisado. Registrar comando, ambiente, exit status, skips e limitações no ledger; falha interrompe promoção da tarefa e volta ao implementador correspondente.
- [ ] Atualizar `doc/MODERNIZATION.md` e `testsuite/README.md` apenas com resultados efetivamente obtidos, distinguindo mock, SQL real e serviço de rede não testado. Documentar a exigência de migração da tarefa 3 e o fallback de recuperação da tarefa 4.
- [ ] Fazer revisão final de conformidade e qualidade do conjunto e verificar `git diff --check`, caminhos alterados, arquivos novos e preservação das interfaces. Integrar somente o conjunto aprovado no worktree isolado; entregar o diff ao usuário sem commit/merge/push/PR.
- [ ] Aceitação: todas as evidências do escopo reproduzíveis, nenhuma regressão inexplicada, nenhum trabalho anterior perdido e nenhuma alegação de servidor funcional ou avanço percentual sem aceitação de produto.

## Matriz comum de validação, após aprovação

Usar dependências do baseline ou um toolchain explicitamente registrado. O wrapper `/tmp/openchange-build-tools/run.py` é um recurso local existente, não uma dependência portátil a introduzir no repositório. Regenerar/configurar somente no worktree isolado quando necessário.

```sh
make -j4 all
make check-namedprops check-mysql-utils check-emsmdb check-ndr-modernization
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest discover -s testsuite/modernization -v
```

Para SQL real, fornecer endpoint descartável por uma das variáveis permitidas e então executar:

```sh
make check-mysql-live
PYTHONPATH=python /usr/bin/python3 -m unittest discover -s python/openchange/tests -v
```

Sanitizadores focados nos casos modificados, com as opções de leak detection padrão:

```sh
make -W testsuite/modernization/namedprops_smoke.c -W testsuite/modernization/mysql_smoke.c -W testsuite/modernization/mysql_backend_smoke.c -W testsuite/modernization/mysql_live_smoke.c check-namedprops check-mysql-utils check-mysql-live CC='gcc -fsanitize=address,undefined -fno-omit-frame-pointer'
```

Não registrar sucesso se testes SQL forem omitidos por falta de endpoint. Não desabilitar detecção de vazamentos para fabricar uma aprovação. Usar um build isolado separado para sanitizer ou reconstruir explicitamente os binários afetados para não misturar artefatos de flags distintas. A matriz completa existente de NSPI/RPC/async/pack/cache deve passar no fechamento se novas falhas ou alterações de ligação/ABI justificarem essa ampliação; seu resultado anterior não é execução nova.

Instalação: reaproveitar `doc/TEST_INSTALL.md` e `script/check_install.py` com DESTDIR vazio e privado. Criar/remover somente fixtures temporárias previstas pelos testes, sem apontar o fluxo para dados existentes ou instalar no host. Qualquer limitação de sandbox é relatada; não alterar permissões do sistema para contorná-la.

## Execução por subagentes, depois da aprovação

1. Revalidar HEAD/status, ler instruções que aparecerem e criar/verificar o worktree isolado pela skill `superpowers:using-git-worktrees`. Se não for possível isolar, relatar o bloqueio; não implementar em `main` como fallback.
2. Manter ledger próprio deste plano no workspace ignorado da skill SDD: identificação do plano, base, arquivos permitidos, estados TDD, evidências, achados e decisões. Não alterar configurações globais ou acrescentar rastreamento de progresso ao produto.
3. Um implementador novo por tarefa, com contexto limpo, texto completo daquela tarefa e arquivos necessários. Seu contrato proíbe commits e novos subagentes. Durante correções, retomar o mesmo implementador em vez de duplicar o trabalho.
4. Congelar snapshot e preparar pacote de revisão **sem depender de commits**: diff antes/depois da tarefa, conteúdo dos novos arquivos, relatório do implementador e resultados. Usar snapshots/patches ignorados para distinguir tarefas sucessivas; `HEAD~1` não representa esse trabalho não commitado.
5. Revisor de conformidade somente leitura confere escopo, aceitação, contratos e ausência de trabalho extra. Outro revisor de qualidade somente leitura confere correção, segurança, ownership, erros e Ponytail. Ambos recebem o mesmo snapshot, com arquivos de relatório distintos; não duplicar testes já comprovados sem motivo concreto.
6. Bloqueios de qualquer revisão retornam ao implementador e passam por nova revisão. Não integrar com achado crítico/importante aberto nem estacionar risco de segurança por limite de rodadas. Registrar no ledger quando uma decisão necessária pertence ao usuário e aguardar essa decisão.
7. Apenas após as duas aprovações e testes, aceitar a tarefa no conjunto isolado e liberar a tarefa dependente. Um implementador por vez basta; qualquer paralelismo futuro exige worktrees separados, arquivos disjuntos e dependências atendidas.
8. Escolher modelo/esforço na execução conforme risco e ferramentas disponíveis, registrando a escolha; revisões de concorrência/segurança exigem julgamento compatível. Não instalar agentes nem mudar `config.toml` nesta tarefa.
9. Ao fim, dois pareceres finais sobre o conjunto, diff revisado e resultados; pedir autorização separada se o usuário desejar commit, merge, push, PR ou implantação. Não executar limpeza destrutiva de artefatos existentes.

## Backlog preservado para planos próprios

- **Armazenamento:** identificar uma fonte concreta de backend e mapear callbacks de pasta/mensagem/anexo, ownership e persistência antes de propor implementação. A API/loader existente deve ser aproveitada; nenhuma escolha de SOGo, IMAP, SQL de conteúdo ou plugin externo foi aprovada.
- **Cliente moderno:** registrar edição/build de Outlook e escolher o caminho HTTP/Autodiscover com especificação e critérios de autenticação, sessão e notificações. Não confundir TLS/reverse proxy com implementação do protocolo.
- **Servidor e operação:** somente após os critérios de readiness, preparar VM descartável, AD, storage, startup/health, reset e validação real. Precisam ser fornecidos SO/recursos/papel do servidor; nenhum destino/acesso foi presumido.
- **Demais áreas:** cache/identidade, bindings Python C, serviços web, dependências atualizadas e backup/restore conservam seus bloqueios registrados. Não entram como refatorações oportunistas destas tarefas.

## Autorrevisão e handoff

Os requisitos de preservação, planejamento antes de execução, TDD, revisão independente e autorização separada estão cobertos pelo Contrato e pelo fluxo acima. Cada Review Focus tem testes na tarefa proprietária; tarefas 1→2 e 3→4 têm dependências explícitas; as interfaces exportadas são preservadas. As proteções propostas de entradas inválidas e a recusa de esquema SQL não suportado são mudanças de comportamento intencionais de segurança, submetidas à aprovação deste plano, não refatorações cosméticas.

Aguardando aprovação do usuário para iniciar a tarefa 1 com execução por subagentes. Nenhuma implementação, commit, merge, push ou PR foi feita nesta rodada.
