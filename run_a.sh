#!/bin/bash
# =============================================================================
# run_a.sh — Одиночный прогон ТОЛЬКО на VM-A ()
#
# Использование:
#   ./run_a.sh /полный/путь/plan.json # прогнать по явному пути
# =============================================================================
set -e

SCRIPT_DIR="/home/p-tomilova/Vm_Orcestr"
PYTHON="python3"
ORCHESTRATOR="$SCRIPT_DIR/src/host_orchestrator_poc.py"
CONFIG_A="$SCRIPT_DIR/configs/vmware_config_a.json"
LOG_DIR="$SCRIPT_DIR/logs"

GREEN='\033[0;32m'; RED='\033[0;31m'; YELLOW='\033[1;33m'; CYAN='\033[0;36m'; NC='\033[0m'

# --- Разрешение пути к test_plan: полный/относительный путь как есть,
#     иначе ищем в test_plans/, иначе (для обратной совместимости) в корне ---
if [ -n "$1" ]; then
    if [ -f "$1" ]; then
        TEST_PLAN="$1"
    elif [ -f "$SCRIPT_DIR/test_plans/$1" ]; then
        TEST_PLAN="$SCRIPT_DIR/test_plans/$1"
    elif [ -f "$SCRIPT_DIR/$1" ]; then
        TEST_PLAN="$SCRIPT_DIR/$1"
    else
        TEST_PLAN="$1"   # не найден нигде -- пусть сработает проверка ниже с понятной ошибкой
    fi
else
    TEST_PLAN="$SCRIPT_DIR/test_plans/test_plan_maxim.json"
fi

echo ""
echo "=============================================="
echo "  VMware Single Orchestration (VM-A only)"
echo "  $(date '+%d.%m.%Y %H:%M:%S')"
echo "=============================================="
echo ""

# --- Проверка файлов ---
echo -e "${YELLOW}[1/3] Проверка файлов...${NC}"
for f in "$ORCHESTRATOR" "$CONFIG_A" "$TEST_PLAN"; do
    if [ ! -f "$f" ]; then
        echo -e "${RED}ОШИБКА: не найден $f${NC}"
        exit 1
    fi
done
echo -e "${GREEN}  OK${NC}"
echo "  test_plan: $TEST_PLAN"
echo ""

# --- Smoke-тест VM-A ---
echo -e "${YELLOW}[2/3] Smoke-тест VM-A...${NC}"
if ! $PYTHON "$ORCHESTRATOR" --smoke --config "$CONFIG_A"; then
    echo -e "${RED}ОШИБКА: smoke-тест VM-A не прошёл.${NC}"
    exit 1
fi
echo ""

# --- Прогон ---
echo -e "${YELLOW}[3/3] Прогон на VM-A...${NC}"
mkdir -p "$LOG_DIR"
LOG="$LOG_DIR/run_a_$(date +%Y%m%d_%H%M%S).log"
echo -e "  лог: ${CYAN}$LOG${NC}"
echo ""

EXIT_A=0
$PYTHON "$ORCHESTRATOR" --test-plan "$TEST_PLAN" --config "$CONFIG_A" 2>&1 | tee "$LOG" || EXIT_A=$?

echo ""
echo "=============================================="
if [ $EXIT_A -eq 0 ]; then
    echo -e "${GREEN}  Готово! VM-A завершилась успешно.${NC}"
else
    echo -e "${RED}  Завершено с ошибкой: VM-A=$EXIT_A${NC}"
fi
echo "  Результаты: /home/p-tomilova/sns_runs/vm_a_5min/"
echo "  Лог:        $LOG"
echo "=============================================="
echo ""
