# Manual de Operaciones y Guía de Uso — Stratum-CLI
### Stratum Sovereign Multi-Tenant Architecture — Isolation-by-Design Tooling Suite

> **«Aislamiento por diseño, no por disciplina»**  
> *(“Isolation by design, not by discipline”)*

**Plataforma:** Stratum-Core Orchestration Engine  
**Versión de CLI:** 2.0.0  
**Arquitecta / Autora:** Sandra Gabriela Puerto Torres  
**Sitio Web:** [https://sandrapuerto.com](https://sandrapuerto.com)  

---

## 📖 Tabla de Contenidos
1. [Introducción y Conceptos Básicos](#1-introducción-y-conceptos-básicos)
2. [Instalación en el Servidor (VPS / Local)](#2-instalación-en-el-servidor-vps--local)
3. [Gestión de Configuración y Topología de Rutas](#3-gestión-de-configuración-y-topología-de-rutas)
4. [Flujo 1: Aprovisionar Base de Datos para un Inquilino](#4-flujo-1-aprovisionar-base-de-datos-para-un-inquilino)
5. [Flujo 2: Gestión de Rutas de Ingreso en la Organización (stratum route)](#5-flujo-2-gestión-de-rutas-de-ingreso-en-la-organización-stratum-route)
6. [Flujo 3: Respaldos (Backups) y Restauración](#6-flujo-3-respaldos-backups-y-restauración)
7. [Flujo 4: Monitoreo, Salud y Diagnóstico (Doctor & Status)](#7-flujo-4-monitoreo-salud-y-diagnóstico-doctor--status)
8. [Flujo 5: Generación de Secretos y Contraseñas (stratum secret)](#8-flujo-5-generación-de-secretos-y-contraseñas-stratum-secret)
9. [Tabla Rápida de Comandos (Cheat Sheet)](#9-tabla-rápida-de-comandos-cheat-sheet)

> 📚 **Ver también:** [Arquitectura e Integración con Overleaf CE (Casos Borde y Limitaciones)](OVERLEAF_INTEGRATION.md)

---

## 1. Introducción y Conceptos Básicos

**Stratum** es una arquitectura de referencia y un conjunto de herramientas para operar múltiples organizaciones (inquilinos) sobre una misma infraestructura, con aislamiento de red por organización y un plano de control administrativo en línea de comandos. Está diseñada para reducir la dependencia de la disciplina operativa en el aislamiento entre inquilinos, y no constituye garantía de resultado.

`stratum-cli` actúa como el programa de ordenador en Python que funciona como plano de control administrativo del ecosistema.

### Principios de Diseño
- **Agnóstico a Directorios:** No asume rutas fijas. Si `stratum-core` y `stratum-cli` conviven en el mismo directorio padre (carpetas hermanas), se auto-detectan automáticamente con cero configuración. Si están en rutas arbitrarias (`/srv/`, `/opt/`, `/data/`), se configuran de forma persistente o mediante variables de entorno y flags.
- **Regla de Oro: Patrón de Nombres `[organizacion]_[servicio]`**
  Cada recurso creado en las bases de datos o en el almacenamiento siempre sigue el formato:
  $$\text{Nombre de Base de Datos} = \text{organizacion}\_\text{servicio}$$
  * **Ejemplo 1:** Para la empresa **SGPT** y su plataforma **Overleaf**, la base de datos se llamará `sgpt_overleaf` y el usuario será `sgpt`.
  * **Ejemplo 2:** Para la empresa **Isora** y su app **Nextcloud**, la base de datos se llamará `isora_nextcloud` y el usuario será `isora`.

---

## 2. Instalación en el Servidor (VPS / Local)

El instalador `install.sh` es interactivo, inteligente y soporta tanto instalaciones del sistema como en el espacio de usuario (sin permisos root).

### Opción A: Instalación Estándar (Recomendada)
Clona el repositorio en cualquier ubicación de tu preferencia (ej. `/opt/stratum-cli` o dentro de tu directorio de proyectos):

```bash
# 1. Clonar el repositorio
git clone https://github.com/sandra-puerto/stratum-cli.git /opt/stratum-cli
cd /opt/stratum-cli

# 2. Ejecutar el instalador
sudo bash install.sh
```

**Comportamiento del Instalador:**
1. **Detección de Versión Previa y Respaldos:** Si ya existe un binario previo en `/usr/local/bin/stratum` o un archivo de configuración, crea automáticamente una copia de seguridad timestamped (`stratum.bak.YYYYMMDD_HHMMSS`) antes de actualizar, con mecanismo de rollback automático en caso de fallos.
2. Si detecta `stratum-core` en la carpeta hermana (`../stratum-core`), te preguntará si deseas usarla.
3. Configura por defecto el directorio de respaldos como carpeta hermana de `stratum-core` llamada `stratum-backups` (al mismo nivel de core, no dentro), permitiéndote también indicar una ruta personalizada.
4. Guarda el perfil en `/etc/stratum/config.json` e instala el ejecutable global en `/usr/local/bin/stratum`.

### Opción B: Instalación Automatizada / CI-CD (No interactiva)
Puedes pasar la ruta explícita y forzar la ejecución desatendida:

```bash
sudo bash install.sh --yes --core-path /srv/infra/stratum-core
```

### Opción C: Instalación sin Root (Espacio de Usuario)
Si eres un sysadmin o desarrollador sin permisos `sudo`:

```bash
INSTALL_DIR=~/.local/bin bash install.sh
```

---

## 3. Gestión de Configuración y Topología de Rutas

Inspecciona la configuración activa y cómo se resuelven las rutas en el host:

```bash
stratum config show
```

### Personalizar Rutas del Sistema
```bash
# Cambiar la ruta hacia Stratum-Core
stratum config set core_path /srv/infra/stratum-core

# Cambiar la carpeta de almacenamiento de backups
stratum config set backup_dir /mnt/volume_backups

# Cambiar el idioma por defecto a español
stratum config set default_lang es
```

---

## 4. Flujo 1: Aprovisionar Base de Datos para un Inquilino

El comando `stratum db create` automatiza la creación de la base de datos, del usuario dedicado, asignación de permisos de mínimos privilegios y generación de credenciales criptográficas de alta entropía.

### Ejemplo A: Overleaf Community Edition (MongoDB)
```bash
stratum db create sgpt overleaf --engine mongo
```
*Salida generada:* Te entregará el bloque exacto de variables listo para copiar y pegar en el archivo `.env` del contenedor de Overleaf (`MONGO_URL`, `MONGO_APP_USER`, `MONGO_APP_PASSWORD`).

### Ejemplo B: Nextcloud o Strapi (PostgreSQL)
```bash
stratum db create isora nextcloud --engine postgres
```

---

## 5. Flujo 2: Gestión de Rutas de Ingreso en la Organización (`stratum route`)

En la arquitectura desacoplada de Stratum, cada organización cuenta con su propia isla soberana (`stratum-org`, típicamente ubicada en `/opt/<ORG>/stratum-org`).

La gestión de enrutamiento inverso (reverse proxy L7) hacia los servicios internos (como Overleaf, Nextcloud, APIs) es **puramente declarativa** y se realiza mediante configuraciones modulares en `nginx/conf.d/<servicio>.conf`.

### Aprovisionar una Ruta de Ingreso
```bash
# Registrar Overleaf para la organización ICG:
stratum route add ICG overleaf --domain latex.icg.com --target overleaf:80

# Registrar con límite de carga personalizado (ej. 250MB):
stratum route add ICG overleaf --domain latex.icg.com --target overleaf:80 --max-body 250M

# Con ruta explícita al repositorio stratum-org si no está en /opt/ICG/stratum-org:
stratum route add ICG overleaf --domain latex.icg.com --org-dir /srv/ICG/stratum-org
```

**Mecanismo de Seguridad Atómica y Rollback:**
1. El CLI genera la configuración de virtual host con soporte nativo de WebSockets y timeouts optimizados.
2. Si el contenedor `stratum-org-<org>-nginx` está en ejecución, ejecuta una prueba de sintaxis (`docker exec ... nginx -t`).
3. **Rollback Automático:** Si la sintaxis falla, revierte inmediatamente el archivo al estado anterior y reporta el error sin afectar el tráfico en curso.
4. Si la sintaxis es válida, ejecuta un hot-reload inmediato (`nginx -s reload`) con **cero caída de servicio**.

### Listar Rutas Activas
```bash
stratum route list ICG
```

### Recargar Rutas Manualmente
```bash
stratum route reload ICG
```

### Eliminar una Ruta
```bash
stratum route remove ICG overleaf
```

---

## 6. Flujo 3: Respaldos (Backups) y Restauración

### Crear un Backup Aislado por Inquilino
Por defecto, la carpeta de respaldos se ubica al mismo nivel que `stratum-core` con el nombre `stratum-backups` (ejemplo: `../stratum-backups/`). Puedes personalizarla en cualquier momento con `stratum config set backup_dir <ruta>` o en cada ejecución con `-o <ruta>`.

Los backups se comprimen y aíslan por organización:

```bash
# Backup de MongoDB para SGPT
stratum backup sgpt overleaf --engine mongo

# Backup de PostgreSQL para Isora especificando destino personalizado
stratum backup isora nextcloud --engine postgres -o /mnt/backups
```

*Estructura de salida generada:*
`<backup_dir>/sgpt/sgpt_overleaf_YYYYMMDD_HHMMSS.archive.gz`

---

### Cómo Restaurar un Backup en caso de emergencia

#### Restaurar MongoDB:
```bash
docker exec -i stratum-database-mongodb mongorestore \
  -u stratum_admin -p TU_PASSWORD_ROOT --authenticationDatabase admin \
  --nsInclude="sgpt_overleaf.*" --gzip --archive < /ruta/al/backup/sgpt_overleaf_20260927_054500.archive.gz
```

#### Restaurar PostgreSQL:
```bash
docker exec -i stratum-database-postgres pg_restore \
  -U stratum_admin -d isora_nextcloud --clean < /ruta/al/backup/isora_nextcloud_20260927_054500.pgdump
```

---

## 7. Flujo 4: Monitoreo, Salud y Diagnóstico (Doctor & Status)

### A. Diagnóstico General del Sistema (`stratum doctor`)
Realiza una auditoría integral que valida:
- Conectividad con el demonio Docker.
- Localización y estructura de `stratum-core` (mostrando si proviene de auto-descubrimiento o configuración).
- Existencia y validez del archivo de configuración persistente.
- Estado de la red DMZ (`stratum_dmz`).
- Optimización de memoria en el Kernel (`vm.overcommit_memory = 1`).
- Permisos restrictivos de archivos de secretos `.env` (`chmod 600`).
- Permisos de escritura en el directorio de backups.

```bash
stratum doctor
```

### B. Estado en Tiempo Real de los Contenedores (`stratum status`)
Inspecciona dinámicamente todos los contenedores de la plataforma y descubre automáticamente los túneles soberanos (`stratum-tunnel-*`) y proxies de frontera (`stratum-org-*-nginx`):

```bash
stratum status
```

---

---

## 8. Flujo 5: Cosechador de Entropía Real y Generación de Secretos (`stratum secret`)

Para configurar archivos `.env` (contraseñas de MongoDB, PostgreSQL, Redis soberano, tokens de sesión de Overleaf y JWT) con grado criptográfico militar sin depender de `openssl` ni utilidades externas.

Stratum implementa un **Motor de Cosecha de Entropía Física Multicapa**:
1. **Caos Atmosférico Planetario:** Muestrea lecturas meteorológicas reales en vivo (temperatura, presión barométrica en hPa, humedad relativa y velocidad del viento) de un pool mundial de coordenadas geográficas aleatorias (Tokio, Reikiavik, Nairobi, Ushuaia, Honolulu, Svalbard, Nuuk, Punta Arenas, El Cairo).
2. **Jitter de Tránsito de Red:** Captura la variación a nivel de nanosegundos en la propagación y llegada de paquetes de red.
3. **Jitter Microarquitectural de Hardware:** Mide deltas de tiempo a nivel de nanosegundos en ciclos de CPU, fallos de caché (*cache misses*) y ordenamiento en memoria heap.
4. **Esponja Criptográfica HMAC-SHA512:** Comprime y fusiona toda la entropía física recolectada con el pool CSPRNG del kernel del sistema operativo (`/dev/urandom` / `CryptGenRandom`).
5. **Resiliencia Offline:** Si el servidor está aislado de internet o detrás de un firewall corporativo, la recolección externa expira rápidamente sin penalización de latencia y conmuta automáticamente a la entropía física de hardware local.

### Generar un secreto con entropía atmosférica y física (32 caracteres):
```bash
stratum secret
```

### Generar una contraseña de longitud personalizada (ej. 24 caracteres):
```bash
stratum secret -l 24
```

### Generar múltiples secretos en una sola cosecha (ej. Redis + Overleaf + JWT):
```bash
stratum secret -n 3
```

### Modo Offline / Aislado (sin llamadas de red externas):
```bash
stratum secret --offline
# o de forma abreviada:
stratum secret -o
```

### Modo Silencioso / Machine-Readable (ideal para scripts bash o pipelines):
```bash
stratum secret -q
# Ejemplo de asignación directa en scripts o variables de entorno:
OVERLEAF_REDIS_PASSWORD=$(stratum secret -q)
```

---

## 9. Tabla Rápida de Comandos (Cheat Sheet)

| Tarea / Operación | Comando CLI |
|---|---|
| **Ver topología y rutas configuradas** | `stratum config show` |
| **Establecer ruta de Stratum-Core** | `stratum config set core_path <ruta>` |
| **Establecer ruta de backups por defecto** | `stratum config set backup_dir <ruta>` |
| **Crear BD MongoDB para un cliente** | `stratum db create <org> <servicio> -e mongo` |
| **Crear BD PostgreSQL para un cliente** | `stratum db create <org> <servicio> -e postgres` |
| **Listar motores de BD disponibles** | `stratum db list-engines` |
| **Aprovisionar ruta de ingreso en la org** | `stratum route add <org> <servicio> --domain <dominio>` |
| **Listar rutas registradas de la org** | `stratum route list <org>` |
| **Eliminar ruta y recargar Nginx** | `stratum route remove <org> <servicio>` |
| **Recargar Nginx de la organización** | `stratum route reload <org>` |
| **Crear Backup de un cliente** | `stratum backup <org> <servicio> -e mongo` |
| **Generar secreto / contraseña criptográfica** | `stratum secret [-l 32] [-n 1]` |
| **Ver estado dinámico de contenedores** | `stratum status` |
| **Ejecutar auditoría y diagnóstico completo** | `stratum doctor` |
| **Ejecutar con ruta de Core específica** | `stratum -C <ruta_core> <comando>` |
| **Cambiar idioma temporalmente** | `stratum -l [es\|en] <comando>` |

---

> **Mantenimiento y Soporte:** Para consultas sobre arquitectura o soporte empresarial, contactar a **contact@isora.com.co** (Reportes de Seguridad: **security@isora.com.co**).
