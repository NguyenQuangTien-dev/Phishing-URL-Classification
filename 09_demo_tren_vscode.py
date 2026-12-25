"""Phishing URL Classification - Demo du doan ten mien phishing trong VS Code Terminal.

Su dung dung 03_predict.py va mo hinh results/3thang/best_model.joblib.
Khong truy cap website; moi URL chi duoc phan tich offline boi ma nguon cu.

Chay: python 09_demo_tren_vscode.py
"""

from pathlib import Path
import subprocess
import sys

PROJECT = Path(__file__).resolve().parent
PREDICT = PROJECT / '03_predict.py'
MODEL = PROJECT / 'results' / '3thang' / 'best_model.joblib'


def main():
    print('=' * 66)
    print('Phishing URL Classification - PHAN LOAI PHISHING BANG AI (DEMO TREN VS CODE)')
    print('=' * 66)
    print('Mo hinh: LightGBM | Du lieu nghien cuu 3 thang')
    print('Phan tich offline ten mien; khong truy cap URL duoc nhap.')
    print('Nhap 0 hoac exit de thoat.\n')

    if not PREDICT.is_file():
        print(f'LOI: Khong tim thay file: {PREDICT.name}')
        print('Hay de file nay cung thu muc voi 03_predict.py.')
        return 1
    if not MODEL.is_file():
        print(f'LOI: Khong tim thay mo hinh: {MODEL.relative_to(PROJECT)}')
        print('Hay kiem tra thu muc results/3thang.')
        return 1

    while True:
        try:
            url = input('\nNhap URL hoac ten mien can kiem tra: ').strip()
        except (EOFError, KeyboardInterrupt):
            print('\nDa thoat chuong trinh.')
            break

        if url.lower() in {'0', 'exit', 'quit', 'thoat'}:
            print('Da thoat chuong trinh.')
            break
        if not url:
            print('Ban chua nhap URL. Hay thu lai.')
            continue

        print('\n' + '-' * 66)
        print('KET QUA PHAN TICH')
        print('-' * 66)
        try:
            result = subprocess.run(
                [sys.executable, str(PREDICT), '--model', str(MODEL), url],
                cwd=PROJECT,
                check=False,
            )
        except OSError as exc:
            print(f'Khong the chay 03_predict.py: {exc}')
            continue
        if result.returncode != 0:
            print('Lenh du doan that bai. Kiem tra thong bao loi phia tren.')
        else:
            print('Luu y: Diem AI khong phai bang chung URL an toan.')

    return 0


if __name__ == '__main__':
    sys.exit(main())
