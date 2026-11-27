from pathlib import Path

Path(__file__).with_name('original.txt').write_text('Staged edit.\n', encoding='utf-8')
print('synthetic write completed')
