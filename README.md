# CyberURL

CyberURL is a web-based cybersecurity project developed with **Python and Django**. It aims to provide a platform for analyzing URLs and identifying potentially suspicious or malicious links.

## Technologies
- Python
- Django
- HTML, CSS, JavaScript
- Docker & Docker Compose

## Project Structure
- `cyberurl/` – Main Django application
- `scanner/` – URL scanning module
- `templates/` – HTML templates
- `Dockerfile` – Docker image configuration
- `docker-compose.yml` – Container orchestration
- `manage.py` – Django management script

## Installation

Clone the repository:

```bash
git clone https://github.com/Mariembenghorbel/cyberurl.git
cd cyberurl
```

Install dependencies:

```bash
pip install -r requirements.txt
```

Run database migrations:

```bash
python manage.py migrate
```

Start the development server:

```bash
python manage.py runserver
```

Open your browser at `http://127.0.0.1:8000/`.

## Author

**Mariem Ben Ghorbel**

GitHub: [@Mariembenghorbel](https://github.com/Mariembenghorbel)
