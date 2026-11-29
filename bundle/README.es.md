# Verificación de la grabación de terminal

Este directorio contiene los datos que se han decidido divulgar. Los bytes ocultos se sustituyen por asteriscos tanto en output.bin como en su reproducción asciicast v2, session.cast. El archivo testigo permite distinguir los bytes ocultos de los asteriscos originales. Se divulgan la salida visible, la longitud de los fragmentos ocultos, el tamaño de la sesión y sus tiempos. Revise la reproducción completa antes de distribuirla.

Obtenga por separado un certificado o conjunto de certificados de confianza para la autoridad de sellado de tiempo. Use una copia revisada de verify.py del directorio bundle de Lyra o compárela con la copia incluida antes de ejecutarla. Se necesitan Python 3 y el ejecutable de OpenSSL. Desde este directorio, ejecute:

```sh
python3 -I /ruta/de/confianza/verify.py . --ca /ruta/de/confianza/tsa-ca.pem
```

El verificador comprueba cada respuesta RFC 3161, recalcula los compromisos de los bytes con sus sales secretas, comprueba el orden y la integridad de los puntos de control y reconstruye session.cast a partir de los bytes divulgados. Después puede reproducir la sesión con asciinema. Las grabaciones v1 usan tiempos de reproducción iguales a cero y un tamaño inicial de 80×24 porque sus pruebas no incluyen tiempos públicos.

## Verificar la exportación con herramientas estándar

Ejecute estos comandos desde el directorio `public/` de la exportación. Use un
conjunto de certificados de confianza para la autoridad de sellado de tiempo
obtenido por separado. Los archivos PEM incluidos ayudan a identificar los
certificados usados durante la exportación.

```sh
ca=/ruta/de/confianza/tsa-ca.pem
openssl ts -verify -data redaction.sha512 -in redaction.sha512.tsr -CAfile "$ca" &&
  sha512sum --check --strict redaction.sha512
```

Compruebe que aparezcan `Verification: OK` y `output.bin: OK`, y que el comando
termine con código cero. Un cambio de un solo byte en `output.bin` basta para
que falle la comprobación. También se comprueban la reproducción, el archivo
testigo, el registro de censura y los demás archivos enumerados en el
manifiesto. Modificar el manifiesto invalida su sello de tiempo. Esta
comprobación requiere el recibo del sellado de la censura y acredita la
integridad desde la exportación.

Compruebe las firmas del manifiesto final y de los puntos de control
originales con el mismo conjunto de certificados:

```sh
(
  set -e
  openssl ts -verify -data final.sha512 -in final.sha512.tsr -CAfile "$ca"
  sha512sum --check --strict final.sha512
  for receipt in blocks/block-*.tsr; do
    [ -f "$receipt" ] || continue
    openssl ts -verify -data "${receipt%.tsr}" -in "$receipt" -CAfile "$ca"
  done
)
```

Estos comandos autentican las declaraciones originales. Para vincular cada
byte divulgado con ellas también hay que recalcular los compromisos de Merkle
a partir de `output.bin` y `witness.bin`, comprobar el orden y la cobertura de
los puntos de control, y comparar la reproducción reconstruida. Una copia
revisada del verificador del repositorio puede hacer estas comprobaciones
independientemente de la copia incluida.

Si el operador entrega el archivo cifrado por separado, añada `--archive /ruta/output.gpg` al comando de verificación de Python para cotejar el texto cifrado con el índice firmado. En el equipo de recuperación que guarda la clave privada, ejecute `gpg --output recovered.bin --decrypt /ruta/output.gpg`. El archivo recuperado incluye toda la salida grabada, incluso los bytes ocultos en este paquete. Las pulsaciones que el terminal no muestra quedan fuera de la grabación.

El sello de tiempo acredita que los datos comprometidos existían a más tardar en el momento indicado. La identidad del operador y el origen de la información mostrada requieren pruebas adicionales.

El directorio blocks/ contiene los puntos de control y sus recibos. tsa-ca.pem conserva el conjunto de certificados usado al exportar, y tsa-certificates.pem contiene los certificados del recibo final de la sesión.
