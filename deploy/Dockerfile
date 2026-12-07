FROM php:8.3-apache

RUN a2enmod ssl headers \
 && a2dissite 000-default \
 && rm /etc/apache2/sites-available/default-ssl.conf

COPY ssl-site.conf /etc/apache2/sites-available/ssl-site.conf
RUN a2ensite ssl-site

COPY www/ /var/www/html/
