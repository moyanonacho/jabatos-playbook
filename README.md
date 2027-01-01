# Jabatos Playbook

Página de entrada al playbook animado del equipo. Este repositorio **no contiene el playbook**:
solo la pantalla que pide el nombre y el código del equipo. El playbook está en una base de datos
privada y solo se entrega a quien da el código correcto y tiene la ficha pagada.

- `index.html`: entrada de jugadores (pide nombre y código una vez cada 2 horas).
- `panel.html`: panel del entrenador (quién ha entrado y quitar o dar acceso). Solo funciona con una cuenta de administrador.
- `supabase/esquema.sql`: tablas y funciones de la base de datos.

Para actualizar el playbook (en el PC de Nacho):
`.venv\Scripts\python.exe -I herramientas\playbook_subir.py jabatos-playbook.html`
