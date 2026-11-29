# Verificación de la grabación de terminal

Este directorio contiene los datos que se han decidido divulgar. Los bytes ocultos se sustituyen por asteriscos tanto en output.bin como en su reproducción asciicast v2, session.cast. El archivo testigo permite distinguir los bytes ocultos de los asteriscos originales. Se divulgan la salida visible, la longitud de los fragmentos ocultos, el tamaño de la sesión y sus tiempos. Revise la reproducción completa antes de distribuirla.

Obtenga por separado un certificado o conjunto de certificados de confianza para la autoridad de sellado de tiempo. Use una copia revisada de verify.py del directorio lyra/bundle de Lyra o compárela con la copia incluida antes de ejecutarla. Se necesitan Python 3 y el ejecutable de OpenSSL. Desde este directorio, ejecute:

```sh
python3 -I /ruta/de/confianza/verify.py . --ca /ruta/de/confianza/tsa-ca.pem
```

El verificador comprueba cada respuesta RFC 3161, recalcula los compromisos de los bytes con sus sales secretas, comprueba el orden y la integridad de los puntos de control y reconstruye session.cast a partir de los bytes divulgados. Después puede reproducir la sesión con asciinema. Las grabaciones v1 usan tiempos de reproducción iguales a cero y un tamaño inicial de 80×24 porque sus pruebas no incluyen tiempos públicos.

Para examinar el último sello de tiempo y verificar el índice final directamente:

```sh
(cd proof && openssl ts -verify -data final.sha512 -in final.sha512.tsr -CAfile /ruta/de/confianza/tsa-ca.pem && sha512sum -c final.sha512)
openssl ts -reply -in proof/final.sha512.tsr -text
```

Si el operador entrega el archivo cifrado por separado, añada `--archive /ruta/output.gpg` al comando de verificación de Python para cotejar el texto cifrado con el índice firmado. En el equipo de recuperación que guarda la clave privada, ejecute `gpg --output recovered.bin --decrypt /ruta/output.gpg`. El archivo recuperado incluye toda la salida grabada, incluso los bytes ocultos en este paquete. Las pulsaciones que el terminal no muestra quedan fuera de la grabación.

El sello de tiempo acredita que los datos comprometidos existían a más tardar en el momento indicado. La identidad del operador y el origen de la información mostrada requieren pruebas adicionales.
