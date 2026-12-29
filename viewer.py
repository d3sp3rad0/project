"""Дополнительный просмотр результатов. Нужен PyQt5."""
from PyQt5.QtWidgets import QApplication,QTabWidget,QPlainTextEdit
from PyQt5.QtGui import QFont
import main as m
import sys
from pathlib import Path
app=QApplication([])
win=QTabWidget()
win.setWindowTitle('Анализ журналов')
win.setStyleSheet('QTabBar::tab {padding:9px;font-size:17px;} QTabBar::tab:selected {background:#bad9ef;} QPlainTextEdit {background:#f1f7fc;color:#101c29;padding:12px;border:1px solid #39678a;}')
def tab(name,text):
    box=QPlainTextEdit(text)
    box.setReadOnly(True)
    box.setFont(QFont('DejaVu Sans Mono',15))
    win.addTab(box,name)
ev=m.read('events')
tab('Данные','events.csv    /    эпизод 1921\n\n сек   узел     субъект    действие\n'+'\n'.join(f'{t:>4}   {h:9}{u:11}{c}' for e,t,h,u,c in ev if e=='1921'))
tab('Отбор','audit.csv    /    FAIL × 3 → SHELL\n\n окно    TP   FP   FN      F1 %    допуск\n'+'\n'.join(f'{r[6]:>4} с  {r[7]:>3}  {r[8]:>3}  {r[9]:>3}    {r[13]:>6}    {r[-1]}' for r in m.read('audit') if r[1]=='FAIL FAIL FAIL SHELL' and r[2]=='1' and int(r[6])>=20))
tab('Решения','decisions.csv    /    контрольные случаи\n\n эпизод    атака    сигнал    исход\n'+'\n'.join(f'{e:>6}       {y}       {r or "–"}        '+('TP' if y=='1' else 'FP' if r else 'TN') if r or y=='0' else f'{e:>6}       1       –        FN' for e,y,r in m.read('decisions') if e in '1921 1922 1923 1924 1961 1962 1967 2041 2161 2281 2321'.split()))
tab('Серии',Path('series.txt').read_text())
tab('Протокол',Path('run.txt').read_text())
win.resize(670,570);win.show()
if '--capture' in sys.argv:
    for i in range(win.count()):
        win.setCurrentIndex(i)
        app.processEvents()
        win.grab().save(f'../figures/v{i}.png')
else:app.exec_()
