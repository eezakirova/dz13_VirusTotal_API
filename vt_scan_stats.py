"""
Скрипт получает результаты анализа файла через VirusTotal API.
1. Установите библиотеку requests
   pip install requests
2. Задайте API ключ
PowerShell:
$env:VT_API_KEY="ВАШ_API_KEY"
CMD:
setx VT_API_KEY "ВАШ_API_KEY"
3. Запуск:
python vt_scan_stats.py <hash_файла>
Пример:
python vt_scan_stats.py de722a0680aa81b7183b423af808581b
"""

import os
import sys
import requests

def get_api_key():
    """Получение API ключа из переменной окружения"""
    key = os.getenv("VT_API_KEY")
    if not key:
        print("API ключ не найден.")
        print("Создайте переменную окружения VT_API_KEY.")
        sys.exit(1)
    return key

def request_file_report(file_hash, api_key):
    """Запрос информации о файле"""
    url = f"https://www.virustotal.com/api/v3/files/{file_hash}"
    headers = {
        "x-apikey": api_key
    }
    response = requests.get(url, headers=headers)
    if response.status_code != 200:
        print("Ошибка запроса:", response.status_code)
        sys.exit(1)
    return response.json()

def print_scan_stats(data):
    """Вывод статистики анализа"""
    stats = data["data"]["attributes"]["last_analysis_stats"]
    print("\nРезультаты анализа файла:\n")
    print("Безопасно:", stats["harmless"])
    print("Подозрительно:", stats["suspicious"])
    print("Вредоносно:", stats["malicious"])
    print("Не определено:", stats["undetected"])


def main():
    if len(sys.argv) < 2:
        print("Укажите hash файла.")
        print("Пример: python vt_scan_stats.py <hash>")
        sys.exit(1)
    file_hash = sys.argv[1]
    api_key = get_api_key()
    data = request_file_report(file_hash, api_key)
    print_scan_stats(data)

if __name__ == "__main__":
    main()